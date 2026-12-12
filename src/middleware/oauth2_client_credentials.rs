//! The `oauth2_client_credentials` middleware: puts an OAuth 2.0 access token obtained with the
//! client credentials grant (RFC 6749 section 4.4) on the request to the upstream. Full reference:
//! `docs/ref/mw-oauth2-client-credentials.md`.
//!
//! ```json
//! { "name": "upstream-token", "type": "oauth2_client_credentials",
//!   "token_url": "https://idp.internal/oauth2/token", "transport": "idp-tls",
//!   "mode": "gateway", "client_id": "podgate", "client_secret": "…",
//!   "scopes": ["orders.write"], "audience": null, "auth_method": "header",
//!   "timeout_ms": 2000, "max_concurrent": 16 }
//! ```
//!
//! - **`gateway`.** podgate is the client. One token is kept for the stage and requested again when
//!   none is kept or less than 30 seconds of its `expires_in` remain; concurrent requests wait on one
//!   fetch. Every request to the upstream gets `Authorization: Bearer <token>`, replacing the client's.
//! - **`client`.** The caller is the client: it sends `Authorization: Basic base64(id:secret)`, podgate
//!   exchanges those credentials for a token (kept per SHA-256 of the credentials, at most 1024 of
//!   them) and the upstream gets `Bearer <token>`. `client_id` and `client_secret` must not be set. A
//!   missing or malformed Basic header, or credentials the token endpoint refuses (`400`, `401`), is
//!   `401` with `WWW-Authenticate: Basic realm="podgate"`.
//! - **The call.** `POST token_url` with `grant_type=client_credentials`, `scope` (space-joined, when
//!   there are scopes) and `audience` (when set); the client authenticates with HTTP Basic
//!   (`auth_method: "header"`, the default) or with `client_id` and `client_secret` in the form
//!   (`"body"`). There is no auto-detection. The answer must be `200` with a string `access_token`
//!   and `token_type` `bearer` in any case; `expires_in` is optional, and without it the token is not
//!   kept. A failed call is `502 {"error":"token endpoint unavailable"}`.
//!
//! The kind sets no claims: it authenticates podgate to the upstream, not the user.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use http::{HeaderName, HeaderValue};
use pingora::http::RequestHeader;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use super::idp::{self, Cache, CallError, Caller, ClientAuth, Endpoint, Settings, basic_parts};
use super::secret::Secret;
use super::{CompileCx, Flow, Kind, RequestCx, challenge, state};
use crate::compile::Invalid;
use crate::error::AppError;
use crate::plan;
use crate::service::resolve::Resolver;
use crate::table::CompiledApp;
use podgate_model::Declared;

/// A token is requested again when less than this remains of its lifetime.
const MARGIN_MS: u64 = 30_000;
/// The longest lifetime a token is kept for, whatever `expires_in` says.
const MAX_LIFETIME_MS: u64 = 24 * 3600 * 1000;
/// The most per-credentials tokens of a `client` stage.
const MAX_CLIENTS: usize = 1024;
/// The longest token.
const MAX_TOKEN_BYTES: usize = 8192;
/// The most scopes.
const MAX_SCOPES: usize = 64;
/// The longest scope, audience, client id or secret.
const MAX_NAME: usize = 512;
/// The default `max_concurrent`.
const DEFAULT_MAX_CONCURRENT: u32 = 16;
/// The challenge of the `401` in `client` mode.
const CHALLENGE: &str = "Basic realm=\"podgate\"";

/// Posture change kinds this middleware reports, see [`Kind::posture`].
pub mod kind {
    /// A `client` stage is gone: callers' credentials are no longer checked with the token endpoint.
    pub const REMOVED: &str = "oauth2_client_credentials_removed";
    /// Another token endpoint issues the token the upstream trusts.
    pub const TOKEN_URL_CHANGED: &str = "oauth2_client_credentials_token_url_changed";
}

/// Who the client is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum Mode {
    /// podgate holds the credentials.
    Gateway,
    /// The caller sends them.
    Client,
}

/// How the client authenticates to the token endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum AuthMethod {
    /// HTTP Basic.
    Header,
    /// `client_id` and `client_secret` in the form.
    Body,
}

/// The configuration of an `oauth2_client_credentials` middleware.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    /// The token endpoint, `http://` or `https://`.
    token_url: String,
    /// A transport of the app that holds the endpoint's CA, SNI and client certificate.
    #[serde(default)]
    transport: Option<String>,
    /// `gateway` or `client`.
    mode: Mode,
    /// The client id (`gateway` mode only).
    #[serde(default)]
    client_id: Option<String>,
    /// The client secret (`gateway` mode only).
    #[serde(default)]
    client_secret: Option<Secret>,
    /// Scopes asked for.
    #[serde(default)]
    scopes: Vec<String>,
    /// The audience asked for.
    #[serde(default)]
    audience: Option<String>,
    /// `header` (default) or `body`.
    #[serde(default)]
    auth_method: Option<AuthMethod>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    max_concurrent: Option<u32>,
}

/// A token and when it stops being worth sending.
#[derive(Debug)]
struct Token {
    value: HeaderValue,
    expires_ms: u64,
}

impl Token {
    fn fresh(&self, now_ms: u64) -> bool {
        self.expires_ms > now_ms.saturating_add(MARGIN_MS)
    }
}

/// The token of a `gateway` stage.
#[derive(Debug, Default)]
struct Slot {
    token: Option<Token>,
    /// The last answer carried no `expires_in`: nothing is kept, so nobody waits for anybody.
    uncacheable: bool,
}

/// What outlives a snapshot push.
#[derive(Debug)]
struct Runtime {
    permits: Semaphore,
    slot: tokio::sync::Mutex<Slot>,
    clients: Mutex<Cache<HeaderValue>>,
}

#[derive(Debug)]
struct Parts {
    endpoint: Endpoint,
    mode: Mode,
    client_id: Option<Box<str>>,
    client_secret: Option<Secret>,
    scopes: Box<[Box<str>]>,
    audience: Option<Box<str>>,
    auth_method: AuthMethod,
    runtime: Arc<Runtime>,
    fingerprint: u64,
}

/// A compiled `oauth2_client_credentials` middleware.
#[derive(Debug)]
pub struct Oauth2ClientCredentials(Box<Parts>);

/// What a request keeps of its stage: the token to send upstream. `HeaderValue` is marked
/// sensitive, so its `Debug` shows nothing.
#[derive(Debug, Default)]
pub struct State {
    bearer: Option<HeaderValue>,
}

fn invalid(message: impl std::fmt::Display) -> Invalid {
    Invalid::new(
        "invalid_middleware",
        format!("oauth2_client_credentials: {message}"),
    )
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

fn plain(text: &str, max: usize) -> bool {
    !text.is_empty() && text.len() <= max && !text.chars().any(char::is_control)
}

/// The token of an answer from the token endpoint.
fn token_of(body: &[u8], now_ms: u64) -> Option<(HeaderValue, Option<u64>)> {
    let Value::Object(object) = serde_json::from_slice::<Value>(body).ok()? else {
        return None;
    };
    let access = object.get("access_token")?.as_str()?;
    if access.is_empty() || access.len() > MAX_TOKEN_BYTES {
        return None;
    }
    if !object
        .get("token_type")?
        .as_str()?
        .eq_ignore_ascii_case("bearer")
    {
        return None;
    }
    let mut value = HeaderValue::from_str(&format!("Bearer {access}")).ok()?;
    value.set_sensitive(true);
    let expires = object
        .get("expires_in")
        .and_then(Value::as_f64)
        .filter(|seconds| seconds.is_finite() && *seconds > 0.0)
        .map(|seconds| {
            let ms = (seconds * 1000.0).min(MAX_LIFETIME_MS as f64) as u64;
            now_ms.saturating_add(ms)
        });
    Some((value, expires))
}

impl Oauth2ClientCredentials {
    /// Gives the stage the resolver its host name (when `token_url` has one) is resolved with.
    pub(crate) fn bind(&mut self, resolver: &Resolver) {
        self.0.endpoint.bind(resolver);
    }

    /// Refuses a call that could never be charged to the tenant.
    ///
    /// # Errors
    ///
    /// `invalid_middleware` naming the tenant, the bytes a call needs and the budget.
    pub(crate) fn check_budget(&self, tenant: &str, max_buffer_bytes: u64) -> Result<(), Invalid> {
        Endpoint::check_budget("oauth2_client_credentials", tenant, max_buffer_bytes)
    }

    /// Asks the token endpoint for a token for `id` and `secret`.
    async fn fetch(
        &self,
        cx: &RequestCx<'_>,
        id: &str,
        secret: &str,
        refusal: AppError,
    ) -> Result<(HeaderValue, Option<u64>), AppError> {
        let mut form = String::new();
        idp::push_field(&mut form, "grant_type", "client_credentials");
        if !self.0.scopes.is_empty() {
            idp::push_field(&mut form, "scope", &self.0.scopes.join(" "));
        }
        if let Some(audience) = &self.0.audience {
            idp::push_field(&mut form, "audience", audience);
        }
        let client = match self.0.auth_method {
            AuthMethod::Header => ClientAuth::Basic { id, secret },
            AuthMethod::Body => {
                idp::push_field(&mut form, "client_id", id);
                idp::push_field(&mut form, "client_secret", secret);
                ClientAuth::None
            }
        };
        let caller = Caller {
            auth: cx.auth,
            policy: cx.policy,
            budget: cx.tenant,
            tenant: cx.app.tenant(),
        };
        let reply = self
            .0
            .endpoint
            .post(&caller, &self.0.runtime.permits, &form, &client)
            .await
            .map_err(|why| match why {
                CallError::Saturated => AppError::IdpSaturated,
                CallError::Failed(why) => {
                    tracing::warn!(app = cx.app.id(), %why, "token request failed");
                    AppError::TokenEndpointUnavailable
                }
            })?;
        if reply.status == 200 {
            return token_of(&reply.body, unix_ms()).ok_or_else(|| {
                tracing::warn!(app = cx.app.id(), "token answer is not a bearer token");
                AppError::TokenEndpointUnavailable
            });
        }
        tracing::warn!(
            app = cx.app.id(),
            status = reply.status,
            "token endpoint answered a status other than 200"
        );
        if self.0.mode == Mode::Client && matches!(reply.status, 400 | 401) {
            Err(refusal)
        } else {
            Err(AppError::TokenEndpointUnavailable)
        }
    }

    /// The token of a `gateway` stage: the kept one, or one fetched while others wait.
    async fn gateway_token(&self, cx: &RequestCx<'_>) -> Result<HeaderValue, AppError> {
        let (Some(id), Some(secret)) = (&self.0.client_id, &self.0.client_secret) else {
            return Err(AppError::TokenEndpointUnavailable);
        };
        let slot = self.0.runtime.slot.lock().await;
        if let Some(token) = slot.token.as_ref().filter(|token| token.fresh(unix_ms())) {
            return Ok(token.value.clone());
        }
        // A token endpoint that gives no lifetime is asked every time, so nobody waits on anybody.
        let held = if slot.uncacheable {
            drop(slot);
            None
        } else {
            Some(slot)
        };
        let (value, expires) = self
            .fetch(cx, id, secret.expose(), AppError::TokenEndpointUnavailable)
            .await?;
        let mut slot = match held {
            Some(slot) => slot,
            None => self.0.runtime.slot.lock().await,
        };
        slot.uncacheable = expires.is_none();
        slot.token = expires.map(|expires_ms| Token {
            value: value.clone(),
            expires_ms,
        });
        Ok(value)
    }

    /// The token of a `client` stage for the credentials of the request.
    async fn client_token(&self, cx: &RequestCx<'_>) -> Result<HeaderValue, AppError> {
        let mut values = cx
            .session
            .req_header()
            .headers
            .get_all(http::header::AUTHORIZATION)
            .iter();
        let credentials = match (values.next(), values.next()) {
            (Some(value), None) => basic_parts(value.as_bytes()),
            _ => None,
        };
        let Some((id, secret)) =
            credentials.filter(|(id, secret)| plain(id, MAX_NAME) && plain(secret, 4 * MAX_NAME))
        else {
            return Err(AppError::ClientCredentialsUnauthorized);
        };
        let key: [u8; 32] = digest(&SHA256, format!("{id}:{secret}").as_bytes())
            .as_ref()
            .try_into()
            .unwrap_or_default();
        let now_ms = unix_ms();
        if let Some(value) = self
            .0
            .runtime
            .clients
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key, now_ms)
        {
            return Ok(value);
        }
        let (value, expires) = self
            .fetch(cx, &id, &secret, AppError::ClientCredentialsUnauthorized)
            .await?;
        if let Some(expires_ms) = expires {
            // Kept until the margin starts, so a token that is nearly stale is fetched again.
            self.0
                .runtime
                .clients
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .put(
                    key,
                    value.clone(),
                    expires_ms.saturating_sub(MARGIN_MS),
                    now_ms,
                );
        }
        Ok(value)
    }
}

impl Kind for Oauth2ClientCredentials {
    type State = State;

    fn compile(declared: &Declared, cx: &mut CompileCx<'_>) -> Result<Self, Invalid> {
        let config: Config =
            serde_json::from_value(Value::Object(declared.config.clone())).map_err(invalid)?;
        let endpoint = Endpoint::compile(
            cx.app,
            &Settings {
                kind: "oauth2_client_credentials",
                field: "token_url",
                address: &config.token_url,
                transport: config.transport.as_deref(),
                timeout_ms: config.timeout_ms,
                max_concurrent: config.max_concurrent,
                default_concurrent: DEFAULT_MAX_CONCURRENT,
            },
        )?;
        match config.mode {
            Mode::Gateway => {
                let (Some(id), Some(secret)) = (&config.client_id, &config.client_secret) else {
                    return Err(invalid(
                        "`gateway` mode needs `client_id` and `client_secret`",
                    ));
                };
                if !plain(id, MAX_NAME) || !plain(secret.expose(), 4 * MAX_NAME) {
                    return Err(invalid(
                        "`client_id` and `client_secret` are not empty and have no control character",
                    ));
                }
            }
            Mode::Client => {
                if config.client_id.is_some() || config.client_secret.is_some() {
                    return Err(invalid(
                        "`client` mode takes the credentials from the request: `client_id` and `client_secret` must be absent",
                    ));
                }
            }
        }
        if config.scopes.len() > MAX_SCOPES
            || config
                .scopes
                .iter()
                .any(|scope| !plain(scope, MAX_NAME) || scope.chars().any(char::is_whitespace))
        {
            return Err(invalid(format!(
                "`scopes` lists at most {MAX_SCOPES} scopes with no space or control character"
            )));
        }
        if config
            .audience
            .as_deref()
            .is_some_and(|audience| !plain(audience, MAX_NAME))
        {
            return Err(invalid(
                "`audience` is not empty and has no control character",
            ));
        }
        let permits = endpoint.permits();
        Ok(Self(Box::new(Parts {
            endpoint,
            mode: config.mode,
            client_id: config.client_id.map(Into::into),
            client_secret: config.client_secret,
            scopes: config.scopes.into_iter().map(Into::into).collect(),
            audience: config.audience.map(Into::into),
            auth_method: config.auth_method.unwrap_or(AuthMethod::Header),
            runtime: Arc::new(Runtime {
                permits,
                slot: tokio::sync::Mutex::new(Slot::default()),
                clients: Mutex::new(Cache::new(MAX_CLIENTS)),
            }),
            fingerprint: state::fingerprint(declared),
        })))
    }

    async fn request(&self, cx: &mut RequestCx<'_>, state: &mut State) -> pingora::Result<Flow> {
        let token = match self.0.mode {
            Mode::Gateway => self.gateway_token(cx).await,
            Mode::Client => self.client_token(cx).await,
        };
        match token {
            Ok(value) => {
                state.bearer = Some(value);
                Ok(Flow::Continue)
            }
            Err(err) => {
                *cx.capacity_refusal = err.is_capacity_refusal();
                *cx.reason = Some(err.log_reason());
                if matches!(err, AppError::ClientCredentialsUnauthorized) {
                    challenge::refuse(cx, &err, CHALLENGE).await?;
                } else {
                    crate::respond::write_error(cx.session, &err).await?;
                }
                Ok(Flow::Respond)
            }
        }
    }

    fn upstream_request(
        &self,
        request: &mut RequestHeader,
        state: &mut State,
    ) -> pingora::Result<()> {
        if let Some(bearer) = state.bearer.take() {
            request.insert_header(http::header::AUTHORIZATION, bearer)?;
        }
        Ok(())
    }

    /// A `client` stage that goes no longer checks the callers' credentials; another token
    /// endpoint issues what the upstream trusts.
    fn posture(&self, new: Option<&Self>) -> Vec<&'static str> {
        let Some(new) = new else {
            return if self.0.mode == Mode::Client {
                vec![kind::REMOVED]
            } else {
                Vec::new()
            };
        };
        let (old, now) = (&*self.0, &*new.0);
        let mut kinds = Vec::new();
        if !old.endpoint.same_url(&now.endpoint) {
            kinds.push(kind::TOKEN_URL_CHANGED);
        }
        if now.endpoint.skips_verification() && !old.endpoint.skips_verification() {
            kinds.push(plan::kind::UPSTREAM_TLS_VERIFICATION_DISABLED);
        }
        kinds
    }

    /// The `Authorization` header is replaced by the token: a mirror must never copy either.
    fn carries_identity(&self, name: &HeaderName) -> bool {
        name == http::header::AUTHORIZATION
    }

    /// What the stage does; never the client secret or a token.
    fn describe(&self) -> Value {
        let parts = &*self.0;
        json!({
            "token_url": parts.endpoint.display(),
            "transport": parts.endpoint.transport_name(),
            "mode": match parts.mode { Mode::Gateway => "gateway", Mode::Client => "client" },
            "client_id": parts.client_id,
            "scopes": parts.scopes,
            "audience": parts.audience,
            "auth_method": match parts.auth_method { AuthMethod::Header => "header", AuthMethod::Body => "body" },
            "timeout_ms": u64::try_from(parts.endpoint.timeout().as_millis()).unwrap_or(u64::MAX),
            "max_concurrent": parts.endpoint.max_concurrent(),
        })
    }
}

/// The permits and tokens of every `oauth2_client_credentials` middleware of the live table, kept
/// by the shared [`state::Registry`] and settled at the swap site.
#[derive(Debug, Default)]
pub(crate) struct Registry(state::Registry<Runtime>);

impl Registry {
    /// See [`state::Registry::settle`].
    pub(crate) fn settle(&self, apps: &mut [CompiledApp]) {
        self.0.settle(apps, |stage| match stage {
            super::Stage::Oauth2ClientCredentials(auth) => {
                Some((auth.0.fingerprint, &mut auth.0.runtime))
            }
            _ => None,
        });
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::wasm as engine;

    fn app() -> podgate_model::App {
        serde_json::from_value(json!({
            "id": "a", "tenant": "t1", "declared_by": "test", "tls": {"mode": "acme"},
            "routers": [], "revisions": [],
        }))
        .expect("app")
    }

    fn compile(config: &Value) -> Result<Oauth2ClientCredentials, Invalid> {
        let mut declared = json!({"name": "token", "type": "oauth2_client_credentials"});
        if let (Some(object), Some(extra)) = (declared.as_object_mut(), config.as_object()) {
            object.extend(extra.clone());
        }
        let declared: Declared = serde_json::from_value(declared).expect("declared");
        let app = app();
        let mut compiler = engine::Compiler::default();
        Oauth2ClientCredentials::compile(
            &declared,
            &mut CompileCx {
                app: &app,
                engine: &mut compiler,
                portal: None,
            },
        )
    }

    fn gateway(extra: &Value) -> Value {
        let mut config = json!({
            "token_url": "http://10.0.0.7:8080/token", "mode": "gateway",
            "client_id": "podgate", "client_secret": "s3cret-value",
        });
        if let (Some(object), Some(extra)) = (config.as_object_mut(), extra.as_object()) {
            object.extend(extra.clone());
        }
        config
    }

    #[test]
    fn oauth2_client_credentials_invalid_config_rejected() {
        for (bad, config, names) in [
            (
                "no secret",
                gateway(&json!({"client_secret": null})),
                "`gateway` mode needs `client_id` and `client_secret`",
            ),
            (
                "no id",
                gateway(&json!({"client_id": null})),
                "`gateway` mode needs `client_id` and `client_secret`",
            ),
            (
                "unknown mode",
                gateway(&json!({"mode": "both"})),
                "unknown variant `both`, expected `gateway` or `client`",
            ),
            (
                "unknown auth_method",
                gateway(&json!({"auth_method": "auto"})),
                "unknown variant `auto`, expected `header` or `body`",
            ),
            (
                "scope with a space",
                gateway(&json!({"scopes": ["a b"]})),
                "`scopes` lists at most 64 scopes with no space",
            ),
            (
                "empty audience",
                gateway(&json!({"audience": ""})),
                "`audience` is not empty",
            ),
            (
                "timeout",
                gateway(&json!({"timeout_ms": 10_001})),
                "`timeout_ms` is in 1..=10000",
            ),
            (
                "unknown field",
                gateway(&json!({"nope": 1})),
                "unknown field `nope`",
            ),
            (
                "credentials in client mode",
                json!({"token_url": "http://10.0.0.7/token", "mode": "client", "client_id": "x"}),
                "`client_id` and `client_secret` must be absent",
            ),
            (
                "secret in client mode",
                json!({"token_url": "http://10.0.0.7/token", "mode": "client", "client_secret": "x"}),
                "`client_id` and `client_secret` must be absent",
            ),
        ] {
            let err = compile(&config).expect_err(bad);
            assert_eq!(err.code, "invalid_middleware", "{bad}");
            assert!(err.message.contains(names), "{bad}: {}", err.message);
        }
        compile(&gateway(
            &json!({"scopes": ["a", "b"], "audience": "api", "auth_method": "body"}),
        ))
        .expect("a full gateway config compiles");
        compile(&json!({"token_url": "http://10.0.0.7/token", "mode": "client"}))
            .expect("a client config compiles");
    }

    #[test]
    fn a_token_answer_must_be_a_bearer_token() {
        let (value, expires) = token_of(
            br#"{"access_token":"abc","token_type":"BEARER","expires_in":60}"#,
            1_000,
        )
        .expect("a token");
        assert_eq!(value.to_str().expect("text"), "Bearer abc");
        assert_eq!(format!("{value:?}"), "Sensitive");
        assert_eq!(expires, Some(61_000));
        let (_, none) =
            token_of(br#"{"access_token":"abc","token_type":"bearer"}"#, 0).expect("token");
        assert_eq!(none, None, "no expires_in, no keeping");
        for bad in [
            &br#"{"access_token":"abc","token_type":"mac"}"#[..],
            br#"{"access_token":"abc"}"#,
            br#"{"token_type":"bearer"}"#,
            br#"{"access_token":"","token_type":"bearer"}"#,
            br#"{"access_token":7,"token_type":"bearer"}"#,
            br#"{"access_token":"a\nb","token_type":"bearer"}"#,
            b"[]",
            b"not json",
        ] {
            assert!(
                token_of(bad, 0).is_none(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        let (_, capped) = token_of(
            br#"{"access_token":"a","token_type":"bearer","expires_in":999999999}"#,
            0,
        )
        .expect("token");
        assert_eq!(capped, Some(MAX_LIFETIME_MS), "a lifetime is capped");
    }

    #[test]
    fn a_token_is_stale_within_the_margin() {
        let token = Token {
            value: HeaderValue::from_static("Bearer t"),
            expires_ms: 100_000,
        };
        assert!(token.fresh(69_999));
        assert!(!token.fresh(70_000), "30 s left is not enough");
        assert!(!token.fresh(100_000));
    }

    #[test]
    fn explain_shows_no_secret_and_a_gateway_removal_is_no_posture_change() {
        let auth = compile(&gateway(&json!({}))).expect("compiled");
        let shown = auth.describe().to_string();
        assert!(
            shown.contains("podgate") && shown.contains("gateway"),
            "{shown}"
        );
        assert!(!shown.contains("s3cret-value"), "{shown}");
        assert!(auth.posture(None).is_empty());
        let client = compile(&json!({"token_url": "http://10.0.0.7/token", "mode": "client"}))
            .expect("compiled");
        assert_eq!(client.posture(None), [kind::REMOVED]);
        let moved = compile(&gateway(
            &json!({"token_url": "http://10.0.0.8:8080/token"}),
        ))
        .expect("compiled");
        assert_eq!(auth.posture(Some(&moved)), [kind::TOKEN_URL_CHANGED]);
        assert!(auth.carries_identity(&http::header::AUTHORIZATION));
    }
}
