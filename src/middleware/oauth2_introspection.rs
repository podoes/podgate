//! The `oauth2_introspection` middleware: asks an authorization server (RFC 7662) whether the
//! bearer token of a request is active. Full reference: `docs/ref/mw-oauth2-introspection.md`.
//!
//! ```json
//! { "name": "introspect", "type": "oauth2_introspection",
//!   "address": "https://idp.internal/oauth2/introspect", "transport": "idp-tls",
//!   "client_id": "podgate", "client_secret": "…", "token_type_hint": "access_token",
//!   "required_scopes": ["api.read"], "audience": "https://api.example.com",
//!   "forward_claims": { "sub": "x-user" }, "cache_secs": 30,
//!   "timeout_ms": 2000, "max_concurrent": 64 }
//! ```
//!
//! The token comes only from `Authorization: Bearer`. The call is `POST <address>` with
//! `token=<token>` (and `token_type_hint`) as a form, authenticated with HTTP Basic when there is a
//! `client_secret` and with `client_id` in the form otherwise. The answer must be `200` with a JSON
//! object that has a boolean `active`; anything else is `503 {"error":"authorizer unavailable"}`,
//! never the same code as a refusal, and the request is never passed on.
//!
//! - **`401`.** No token, `active: false`, an `exp` at or before now, or an `aud` that lacks
//!   `audience`. `WWW-Authenticate: Bearer realm="podgate", error="invalid_token"`.
//! - **`403`.** Active, but a `required_scopes` entry is missing from the space-separated `scope`.
//! - **Cache.** With `cache_secs` above zero, the answer for a token is kept until the earlier of
//!   `cache_secs` and the token's `exp`, keyed by the SHA-256 of the token (the token is never
//!   stored), at most 4096 entries per stage; a full cache drops the entry that expires first. The
//!   requirements are checked on every request, cached or not.
//! - **Claims.** The introspection answer is the request's claims ([`RequestCx::claims`]), and
//!   `forward_claims` copies claims into request headers as `jwt_auth` does.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use http::HeaderName;
use pingora::http::RequestHeader;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::sync::Semaphore;

use super::idp::{self, Cache, CallError, Caller, ClientAuth, Endpoint, Settings};
use super::jwt_auth::check_forward_claims;
use super::jwt_auth::claims::header_text;
use super::portal::pin::Login;
use super::secret::Secret;
use super::{CompileCx, Flow, Kind, RequestCx, challenge, state};
use crate::compile::Invalid;
use crate::error::AppError;
use crate::plan;
use crate::service::resolve::Resolver;
use crate::table::CompiledApp;
use podgate_model::Declared;

/// The most entries of the answer cache.
const MAX_CACHE: usize = 4096;
/// The longest `cache_secs`.
const MAX_CACHE_SECS: u64 = 3600;
/// The longest token a request may present.
const MAX_TOKEN_BYTES: usize = 4096;
/// The most `required_scopes`.
const MAX_SCOPES: usize = 64;
/// The longest scope, audience or client id.
const MAX_NAME: usize = 512;
/// The default `max_concurrent`.
const DEFAULT_MAX_CONCURRENT: u32 = 64;
/// The challenge of the `401`.
const CHALLENGE: &str = "Bearer realm=\"podgate\", error=\"invalid_token\"";

/// Posture change kinds this middleware reports, see [`Kind::posture`].
pub mod kind {
    /// The middleware is gone: tokens are no longer checked.
    pub const REMOVED: &str = "oauth2_introspection_removed";
    /// Another endpoint decides which tokens are active.
    pub const ENDPOINT_CHANGED: &str = "oauth2_introspection_endpoint_changed";
    /// A scope or the audience is no longer required, or the audience changed.
    pub const REQUIREMENTS_LOOSENED: &str = "oauth2_introspection_requirements_loosened";
    /// A revoked token stays accepted for longer: the cache is on or holds answers longer.
    pub const CACHE_LONGER: &str = "oauth2_introspection_cache_longer";
}

/// The configuration of an `oauth2_introspection` middleware.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    /// The introspection endpoint, `http://` or `https://`.
    address: String,
    /// A transport of the app that holds the endpoint's CA, SNI and client certificate.
    #[serde(default)]
    transport: Option<String>,
    /// The client id of podgate at the authorization server.
    #[serde(default)]
    client_id: Option<String>,
    /// The client secret; with it the call authenticates with HTTP Basic.
    #[serde(default)]
    client_secret: Option<Secret>,
    /// `access_token` or `refresh_token`.
    #[serde(default)]
    token_type_hint: Option<String>,
    /// Scopes the token must have.
    #[serde(default)]
    required_scopes: Vec<String>,
    /// An audience the token's `aud` must hold.
    #[serde(default)]
    audience: Option<String>,
    /// Claim name to the request header it is copied into.
    #[serde(default)]
    forward_claims: BTreeMap<String, String>,
    /// Seconds an answer is kept, 0 to 3600. Default 0: no cache.
    #[serde(default)]
    cache_secs: Option<u64>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    max_concurrent: Option<u32>,
}

/// What outlives a snapshot push: the permits and the answers.
#[derive(Debug)]
struct Runtime {
    permits: Semaphore,
    cache: Mutex<Cache<Arc<Map<String, Value>>>>,
}

#[derive(Debug)]
struct Parts {
    endpoint: Endpoint,
    client_id: Option<Box<str>>,
    client_secret: Option<Secret>,
    hint: Option<Box<str>>,
    required_scopes: Box<[Box<str>]>,
    audience: Option<Box<str>>,
    forward: Box<[(Box<str>, HeaderName)]>,
    cache_secs: u64,
    runtime: Arc<Runtime>,
    fingerprint: u64,
}

/// A compiled `oauth2_introspection` middleware.
#[derive(Debug)]
pub struct Oauth2Introspection(Box<Parts>);

/// What a request keeps of its stage.
#[derive(Debug, Default)]
pub struct State {
    /// The token was found active and met every requirement.
    identified: bool,
}

fn invalid(message: impl std::fmt::Display) -> Invalid {
    Invalid::new(
        "invalid_middleware",
        format!("oauth2_introspection: {message}"),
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

/// The token of `Authorization: Bearer`, when the request has exactly one non-empty one.
fn bearer(request: &RequestHeader) -> Option<&str> {
    let mut values = request.headers.get_all(http::header::AUTHORIZATION).iter();
    let value = values.next()?.as_bytes();
    if values.next().is_some() {
        return None;
    }
    let (scheme, rest) = value.split_at_checked(6)?;
    if !scheme.eq_ignore_ascii_case(b"bearer") {
        return None;
    }
    let token = std::str::from_utf8(rest.strip_prefix(b" ")?.trim_ascii()).ok()?;
    (!token.is_empty() && token.len() <= MAX_TOKEN_BYTES && !token.chars().any(char::is_whitespace))
        .then_some(token)
}

/// The introspection answer in `body`: a JSON object with a boolean `active`.
fn answer(body: &[u8]) -> Option<Map<String, Value>> {
    match serde_json::from_slice::<Value>(body).ok()? {
        Value::Object(object) if object.get("active").is_some_and(Value::is_boolean) => {
            Some(object)
        }
        _ => None,
    }
}

/// Whether `value` (a string, or a list of strings) holds `wanted`.
fn holds(value: Option<&Value>, wanted: &str) -> bool {
    match value {
        Some(Value::String(text)) => text == wanted,
        Some(Value::Array(items)) => items.iter().any(|item| item.as_str() == Some(wanted)),
        _ => false,
    }
}

impl Oauth2Introspection {
    /// Gives the stage the resolver its host name (when `address` has one) is resolved with.
    pub(crate) fn bind(&mut self, resolver: &Resolver) {
        self.0.endpoint.bind(resolver);
    }

    /// Refuses a call that could never be charged to the tenant.
    ///
    /// # Errors
    ///
    /// `invalid_middleware` naming the tenant, the bytes a call needs and the budget.
    pub(crate) fn check_budget(&self, tenant: &str, max_buffer_bytes: u64) -> Result<(), Invalid> {
        Endpoint::check_budget("oauth2_introspection", tenant, max_buffer_bytes)
    }

    /// Judges an answer against the stage's requirements.
    fn judge(&self, claims: &Map<String, Value>, now_ms: u64) -> Result<(), AppError> {
        if claims.get("active") != Some(&Value::Bool(true)) {
            return Err(AppError::IntrospectionUnauthorized);
        }
        if let Some(exp) = claims.get("exp").and_then(Value::as_f64)
            && exp * 1000.0 <= now_ms as f64
        {
            return Err(AppError::IntrospectionUnauthorized);
        }
        if let Some(audience) = &self.0.audience
            && !holds(claims.get("aud"), audience)
        {
            return Err(AppError::IntrospectionUnauthorized);
        }
        let granted = claims
            .get("scope")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if self
            .0
            .required_scopes
            .iter()
            .any(|scope| !granted.split(' ').any(|have| have == &**scope))
        {
            return Err(AppError::IntrospectionForbidden);
        }
        Ok(())
    }

    /// The introspection answer for `token`, from the cache or the authorization server.
    async fn introspect(
        &self,
        cx: &RequestCx<'_>,
        token: &str,
    ) -> Result<Arc<Map<String, Value>>, AppError> {
        let key: [u8; 32] = digest(&SHA256, token.as_bytes())
            .as_ref()
            .try_into()
            .unwrap_or_default();
        let now_ms = unix_ms();
        if self.0.cache_secs > 0
            && let Some(hit) = self
                .0
                .runtime
                .cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&key, now_ms)
        {
            return Ok(hit);
        }
        let mut form = String::new();
        idp::push_field(&mut form, "token", token);
        if let Some(hint) = &self.0.hint {
            idp::push_field(&mut form, "token_type_hint", hint);
        }
        let client = match (&self.0.client_id, &self.0.client_secret) {
            (Some(id), Some(secret)) => ClientAuth::Basic {
                id,
                secret: secret.expose(),
            },
            (Some(id), None) => {
                idp::push_field(&mut form, "client_id", id);
                ClientAuth::None
            }
            _ => ClientAuth::None,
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
                    tracing::warn!(app = cx.app.id(), %why, "introspection call failed");
                    AppError::IntrospectionUnavailable
                }
            })?;
        if reply.status != 200 {
            tracing::warn!(
                app = cx.app.id(),
                status = reply.status,
                "introspection answered a status other than 200"
            );
            return Err(AppError::IntrospectionUnavailable);
        }
        let claims = Arc::new(answer(&reply.body).ok_or_else(|| {
            tracing::warn!(app = cx.app.id(), "introspection answer is malformed");
            AppError::IntrospectionUnavailable
        })?);
        if self.0.cache_secs > 0 && claims.get("active") == Some(&Value::Bool(true)) {
            let mut until = now_ms.saturating_add(self.0.cache_secs * 1000);
            if let Some(exp) = claims.get("exp").and_then(Value::as_f64) {
                until = until.min((exp * 1000.0).max(0.0) as u64);
            }
            if until > now_ms {
                self.0
                    .runtime
                    .cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .put(key, Arc::clone(&claims), until, now_ms);
            }
        }
        Ok(claims)
    }
}

impl Kind for Oauth2Introspection {
    type State = State;

    fn compile(declared: &Declared, cx: &mut CompileCx<'_>) -> Result<Self, Invalid> {
        let config: Config =
            serde_json::from_value(Value::Object(declared.config.clone())).map_err(invalid)?;
        let endpoint = Endpoint::compile(
            cx.app,
            &Settings {
                kind: "oauth2_introspection",
                field: "address",
                address: &config.address,
                transport: config.transport.as_deref(),
                timeout_ms: config.timeout_ms,
                max_concurrent: config.max_concurrent,
                default_concurrent: DEFAULT_MAX_CONCURRENT,
            },
        )?;
        if config.client_secret.is_some() && config.client_id.is_none() {
            return Err(invalid("`client_secret` needs a `client_id`"));
        }
        if config
            .client_id
            .as_deref()
            .is_some_and(|id| !plain(id, MAX_NAME))
        {
            return Err(invalid(
                "`client_id` is not empty and has no control character",
            ));
        }
        if config
            .client_secret
            .as_ref()
            .is_some_and(|secret| !plain(secret.expose(), 4 * MAX_NAME))
        {
            return Err(invalid(
                "`client_secret` is not empty and has no control character",
            ));
        }
        if let Some(hint) = &config.token_type_hint
            && !matches!(hint.as_str(), "access_token" | "refresh_token")
        {
            return Err(invalid(
                "`token_type_hint` is `access_token` or `refresh_token`",
            ));
        }
        if config.required_scopes.len() > MAX_SCOPES
            || config
                .required_scopes
                .iter()
                .any(|scope| !plain(scope, MAX_NAME) || scope.chars().any(char::is_whitespace))
        {
            return Err(invalid(format!(
                "`required_scopes` lists at most {MAX_SCOPES} scopes with no space or control character"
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
        let cache_secs = config.cache_secs.unwrap_or(0);
        if cache_secs > MAX_CACHE_SECS {
            return Err(invalid(format!("`cache_secs` is in 0..={MAX_CACHE_SECS}")));
        }
        let forward = check_forward_claims(config.forward_claims, &[], invalid)?;
        let permits = endpoint.permits();
        Ok(Self(Box::new(Parts {
            endpoint,
            client_id: config.client_id.map(Into::into),
            client_secret: config.client_secret,
            hint: config.token_type_hint.map(Into::into),
            required_scopes: config.required_scopes.into_iter().map(Into::into).collect(),
            audience: config.audience.map(Into::into),
            forward: forward.into(),
            cache_secs,
            runtime: Arc::new(Runtime {
                permits,
                cache: Mutex::new(Cache::new(MAX_CACHE)),
            }),
            fingerprint: state::fingerprint(declared),
        })))
    }

    async fn request(&self, cx: &mut RequestCx<'_>, state: &mut State) -> pingora::Result<Flow> {
        // Whatever follows, nothing the client wrote under a name a claim is copied into may reach
        // the upstream.
        for (_, header) in &self.0.forward {
            cx.session.req_header_mut().remove_header(header);
        }
        let verdict = match bearer(cx.session.req_header()) {
            None => Err(AppError::IntrospectionUnauthorized),
            Some(token) => {
                let token = token.to_owned();
                match self.introspect(cx, &token).await {
                    Ok(claims) => self.judge(&claims, unix_ms()).map(|()| claims),
                    Err(err) => Err(err),
                }
            }
        };
        match verdict {
            Ok(claims) => {
                let request = cx.session.req_header_mut();
                for (claim, header) in &self.0.forward {
                    if let Some(text) = claims.get(&**claim).and_then(header_text)
                        && let Ok(value) = http::HeaderValue::from_str(&text)
                    {
                        request.insert_header(header.clone(), value)?;
                    }
                }
                cx.claims = Some((*claims).clone());
                state.identified = true;
                Ok(Flow::Continue)
            }
            Err(err) => {
                *cx.capacity_refusal = err.is_capacity_refusal();
                *cx.reason = Some(err.log_reason());
                if matches!(err, AppError::IntrospectionUnauthorized) {
                    challenge::refuse(cx, &err, CHALLENGE).await?;
                } else {
                    crate::respond::write_error(cx.session, &err).await?;
                }
                Ok(Flow::Respond)
            }
        }
    }

    /// Dropping the middleware stops checking tokens; every other relaxation accepts a token that
    /// was refused before, or for longer.
    fn posture(&self, new: Option<&Self>) -> Vec<&'static str> {
        let Some(new) = new else {
            return vec![kind::REMOVED];
        };
        let (old, now) = (&*self.0, &*new.0);
        let mut kinds = Vec::new();
        if !old.endpoint.same_url(&now.endpoint) {
            kinds.push(kind::ENDPOINT_CHANGED);
        }
        let scope_dropped = old
            .required_scopes
            .iter()
            .any(|scope| !now.required_scopes.contains(scope));
        if scope_dropped || (old.audience.is_some() && old.audience != now.audience) {
            kinds.push(kind::REQUIREMENTS_LOOSENED);
        }
        if now.cache_secs > old.cache_secs {
            kinds.push(kind::CACHE_LONGER);
        }
        if now.endpoint.skips_verification() && !old.endpoint.skips_verification() {
            kinds.push(plan::kind::UPSTREAM_TLS_VERIFICATION_DISABLED);
        }
        kinds
    }

    fn login(&self) -> Option<Login> {
        Some(Login::Unpinnable)
    }

    fn identified(&self, state: &State) -> bool {
        state.identified
    }

    /// The headers a claim is copied into.
    fn carries_identity(&self, name: &HeaderName) -> bool {
        self.0.forward.iter().any(|(_, header)| header == name)
    }

    /// What the stage checks; never the client secret.
    fn describe(&self) -> Value {
        let parts = &*self.0;
        json!({
            "address": parts.endpoint.display(),
            "transport": parts.endpoint.transport_name(),
            "client_id": parts.client_id,
            "client_authentication": match (&parts.client_id, &parts.client_secret) {
                (Some(_), Some(_)) => "client_secret_basic",
                (Some(_), None) => "client_id_in_body",
                _ => "none",
            },
            "token_type_hint": parts.hint,
            "required_scopes": parts.required_scopes,
            "audience": parts.audience,
            "forward_claims": parts.forward.iter()
                .map(|(claim, header)| (claim.to_string(), json!(header.as_str())))
                .collect::<Map<String, Value>>(),
            "cache_secs": parts.cache_secs,
            "timeout_ms": u64::try_from(parts.endpoint.timeout().as_millis()).unwrap_or(u64::MAX),
            "max_concurrent": parts.endpoint.max_concurrent(),
        })
    }
}

/// The permits and answers of every `oauth2_introspection` middleware of the live table, kept by
/// the shared [`state::Registry`] and settled at the swap site. A push that leaves a middleware's
/// declaration as it was keeps them.
#[derive(Debug, Default)]
pub(crate) struct Registry(state::Registry<Runtime>);

impl Registry {
    /// See [`state::Registry::settle`].
    pub(crate) fn settle(&self, apps: &mut [CompiledApp]) {
        self.0.settle(apps, |stage| match stage {
            super::Stage::Oauth2Introspection(auth) => {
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
            "transports": [{"name": "t", "type": "servers_transport", "server_name": "idp.internal"}],
        }))
        .expect("app")
    }

    fn compile(config: &Value) -> Result<Oauth2Introspection, Invalid> {
        let mut declared = json!({"name": "introspect", "type": "oauth2_introspection"});
        if let (Some(object), Some(extra)) = (declared.as_object_mut(), config.as_object()) {
            object.extend(extra.clone());
        }
        let declared: Declared = serde_json::from_value(declared).expect("declared");
        let app = app();
        let mut compiler = engine::Compiler::default();
        Oauth2Introspection::compile(
            &declared,
            &mut CompileCx {
                app: &app,
                engine: &mut compiler,
                portal: None,
            },
        )
    }

    fn with(extra: &Value) -> Value {
        let mut config = json!({"address": "http://10.0.0.7:8080/introspect"});
        if let (Some(object), Some(extra)) = (config.as_object_mut(), extra.as_object()) {
            object.extend(extra.clone());
        }
        config
    }

    fn judged(config: &Value, claims: &Value) -> Result<(), AppError> {
        let auth = compile(config).expect("compiled");
        let claims = claims.as_object().expect("object").clone();
        auth.judge(&claims, 1_000_000)
    }

    #[test]
    fn oauth2_introspection_invalid_config_rejected() {
        for (bad, config, names) in [
            (
                "secret without id",
                with(&json!({"client_secret": "s"})),
                "`client_secret` needs a `client_id`",
            ),
            (
                "empty secret",
                with(&json!({"client_id": "c", "client_secret": ""})),
                "`client_secret` is not empty",
            ),
            (
                "hint",
                with(&json!({"token_type_hint": "id_token"})),
                "`token_type_hint` is `access_token` or `refresh_token`",
            ),
            (
                "scope with a space",
                with(&json!({"required_scopes": ["a b"]})),
                "`required_scopes` lists at most 64 scopes with no space",
            ),
            (
                "empty audience",
                with(&json!({"audience": ""})),
                "`audience` is not empty",
            ),
            (
                "cache too long",
                with(&json!({"cache_secs": 3601})),
                "`cache_secs` is in 0..=3600",
            ),
            (
                "timeout",
                with(&json!({"timeout_ms": 0})),
                "`timeout_ms` is in 1..=10000",
            ),
            (
                "max_concurrent",
                with(&json!({"max_concurrent": 0})),
                "`max_concurrent` is in 1..=4096",
            ),
            (
                "forward Authorization",
                with(&json!({"forward_claims": {"sub": "authorization"}})),
                "`forward_claims`: \"authorization\" cannot carry a claim",
            ),
            (
                "unknown field",
                with(&json!({"nope": 1})),
                "unknown field `nope`",
            ),
            (
                "not a url",
                with(&json!({"address": "idp.internal/introspect"})),
                "must be an absolute http:// or https:// URL",
            ),
            (
                "unknown transport",
                with(&json!({"transport": "missing"})),
                "transport missing is not declared by the app",
            ),
        ] {
            let err = compile(&config).expect_err(bad);
            assert!(err.message.contains(names), "{bad}: {}", err.message);
        }
        assert_eq!(
            compile(&with(&json!({"transport": "missing"})))
                .expect_err("transport")
                .code,
            "unknown_transport"
        );
        compile(&with(&json!({
            "address": "https://idp.internal/introspect", "transport": "t",
            "client_id": "c", "client_secret": "s", "token_type_hint": "access_token",
            "required_scopes": ["a", "b"], "audience": "api", "cache_secs": 30,
            "forward_claims": {"sub": "x-user"},
        })))
        .expect("a full config compiles");
    }

    #[test]
    fn an_inactive_or_expired_token_is_401_a_missing_scope_403() {
        let config = with(&json!({"required_scopes": ["api.read"], "audience": "api"}));
        let ok =
            json!({"active": true, "scope": "openid api.read", "aud": ["x", "api"], "exp": 2000});
        assert!(judged(&config, &ok).is_ok());
        let unauthorized = |claims: Value| {
            assert!(
                matches!(
                    judged(&config, &claims),
                    Err(AppError::IntrospectionUnauthorized)
                ),
                "{claims}"
            );
        };
        unauthorized(json!({"active": false, "scope": "api.read", "aud": "api"}));
        unauthorized(json!({"active": true, "scope": "api.read", "aud": "api", "exp": 1000}));
        unauthorized(json!({"active": true, "scope": "api.read", "aud": "other"}));
        unauthorized(json!({"active": true, "scope": "api.read"}));
        assert!(matches!(
            judged(
                &config,
                &json!({"active": true, "scope": "openid", "aud": "api"})
            ),
            Err(AppError::IntrospectionForbidden)
        ));
        assert!(
            matches!(
                judged(
                    &config,
                    &json!({"active": true, "scope": "api.reader", "aud": "api"})
                ),
                Err(AppError::IntrospectionForbidden)
            ),
            "a scope is a whole word"
        );
    }

    #[test]
    fn the_answer_must_be_an_object_with_a_boolean_active() {
        assert!(answer(br#"{"active":true,"sub":"a"}"#).is_some());
        assert!(answer(br#"{"active":false}"#).is_some());
        for bad in [
            &br#"{"active":"true"}"#[..],
            b"{}",
            b"[]",
            b"true",
            b"",
            b"{\"active\":true",
        ] {
            assert!(answer(bad).is_none(), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn a_bearer_token_is_read_only_from_authorization() {
        let request = |value: &str| {
            let mut request = RequestHeader::build("GET", b"/", None).expect("request");
            request
                .insert_header("authorization", value)
                .expect("header");
            request
        };
        assert_eq!(bearer(&request("Bearer abc")), Some("abc"));
        assert_eq!(bearer(&request("bearer  abc")), Some("abc"));
        assert_eq!(bearer(&request("Basic abc")), None);
        assert_eq!(bearer(&request("Bearer ")), None);
        assert_eq!(bearer(&request("Bearer a b")), None);
        assert_eq!(
            bearer(&RequestHeader::build("GET", b"/", None).expect("request")),
            None
        );
    }

    #[test]
    fn explain_shows_no_secret_and_posture_names_the_loosening() {
        let old = compile(&with(&json!({
            "client_id": "podgate", "client_secret": "s3cret-value",
            "required_scopes": ["a", "b"], "audience": "api",
        })))
        .expect("compiled");
        let shown = old.describe().to_string();
        assert!(
            shown.contains("podgate") && shown.contains("client_secret_basic"),
            "{shown}"
        );
        assert!(!shown.contains("s3cret-value"), "{shown}");
        assert_eq!(old.posture(None), [kind::REMOVED]);
        let looser = compile(&with(&json!({
            "client_id": "podgate", "client_secret": "s3cret-value",
            "required_scopes": ["a"], "audience": "api", "cache_secs": 10,
            "address": "http://10.0.0.8:8080/introspect",
        })))
        .expect("compiled");
        assert_eq!(
            old.posture(Some(&looser)),
            [
                kind::ENDPOINT_CHANGED,
                kind::REQUIREMENTS_LOOSENED,
                kind::CACHE_LONGER
            ]
        );
    }
}
