//! The `ldap_auth` middleware: checks HTTP Basic credentials against an LDAP directory.
//! Full reference: `docs/ref/mw-ldap-auth.md`.
//!
//! ```json
//! { "name": "ldap", "type": "ldap_auth",
//!   "address": "ldaps://ldap.internal:636", "transport": "ldap-tls",
//!   "base_dn": "ou=people,dc=example,dc=com", "attribute": "uid",
//!   "bind_dn": null, "bind_password": null, "search_filter": null,
//!   "forward_username_header": "x-forwarded-user", "remove_authorization": true,
//!   "cache_secs": 30, "timeout_ms": 2000, "max_concurrent": 32 }
//! ```
//!
//! There is no LDAP crate: [`ber`] is a bounded codec for the three exchanges this stage makes
//! (simple bind, whole-subtree search, unbind). The stage takes one connection per check, with no
//! pooling, and sends an Unbind before it closes. The whole exchange, the dial included, runs under
//! `timeout_ms`, and the address is checked against the upstream address policy on every dial.
//!
//! - **Direct mode** (no `bind_dn`): bind as `<attribute>=<user>,<base_dn>`, the user escaped as one
//!   RDN value (RFC 4514).
//! - **Search mode** (`bind_dn` and `bind_password`): bind as the service account, search `base_dn`
//!   (subtree, size limit 2) for `(&(<attribute>=<user>)<search_filter>)`, require exactly one entry
//!   and bind as its DN with the user's password. The user is a value of the filter, never text in
//!   it, so no input changes its shape.
//! - **Never an empty password.** RFC 4513 treats a bind with a DN and an empty password as
//!   unauthenticated, which many servers answer with success: it is refused before any call.
//! - **`401`.** No usable Basic header, an empty password, or `invalidCredentials` (49) from the
//!   directory, or no unique entry in search mode. Any other failure (no connection, timeout,
//!   another result code, a malformed answer, the service account refused) is `503`.
//! - **Cache.** Only successes, keyed by the SHA-256 of `user:password`, for `cache_secs`, at most
//!   4096 entries per stage.
//!
//! On success the request's claims are `{"sub": <user>}`, `forward_username_header` carries the
//! user (the client's own copy removed first) and, with `remove_authorization` (the default), the
//! `Authorization` header is removed.

pub mod ber;

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use http::{HeaderName, HeaderValue};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use self::ber::{Filter, MAX_MESSAGE, Response};
use super::basic_auth::credentials;
use super::forward_auth;
use super::idp::{Cache, Endpoint, Settings};
use super::portal::pin::Login;
use super::secret::Secret;
use super::{CompileCx, Flow, Kind, RequestCx, challenge, state};
use crate::budget::TenantBudget;
use crate::compile::Invalid;
use crate::error::AppError;
use crate::plan;
use crate::service::resolve::Resolver;
use crate::table::CompiledApp;
use podgate_model::Declared;

/// The most entries of the cache.
const MAX_CACHE: usize = 4096;
/// The longest `cache_secs`.
const MAX_CACHE_SECS: u64 = 3600;
/// The default `max_concurrent`.
const DEFAULT_MAX_CONCURRENT: u32 = 32;
/// The longest `base_dn`, `bind_dn` or filter text.
const MAX_TEXT: usize = 1024;
/// The most entries one search may return before it is judged ambiguous.
const SEARCH_LIMIT: u32 = 2;
/// What a check charges to the tenant's buffer budget: the largest message of each direction and
/// the read buffer.
const CHARGE: u64 = 2 * MAX_MESSAGE as u64 + 16 * 1024;
/// The challenge of the `401`.
const CHALLENGE: &str = "Basic realm=\"podgate\"";
/// LDAP result codes this stage tells apart.
const SUCCESS: u32 = 0;
const SIZE_LIMIT_EXCEEDED: u32 = 4;
const INVALID_CREDENTIALS: u32 = 49;

/// Posture change kinds this middleware reports, see [`Kind::posture`].
pub mod kind {
    /// The middleware is gone: credentials are no longer checked.
    pub const REMOVED: &str = "ldap_auth_removed";
    /// Another directory decides who may sign in.
    pub const DIRECTORY_CHANGED: &str = "ldap_auth_directory_changed";
    /// The stage now talks to the directory without TLS: passwords cross the network in clear.
    pub const PLAINTEXT: &str = "ldap_plaintext";
    /// The filter or base that narrows who may sign in was loosened or removed.
    pub const SCOPE_LOOSENED: &str = "ldap_auth_scope_loosened";
    /// A signed-in user is trusted for longer: the cache is on or holds answers longer.
    pub const CACHE_LONGER: &str = "ldap_auth_cache_longer";
}

/// The configuration of an `ldap_auth` middleware.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    /// `ldap://host[:port]` or `ldaps://host[:port]`. StartTLS is not offered.
    address: String,
    /// A transport of the app that holds the directory's CA, SNI and client certificate.
    #[serde(default)]
    transport: Option<String>,
    /// The entry the users are under.
    base_dn: String,
    /// The attribute that holds the user name, such as `uid`.
    attribute: String,
    /// The service account of search mode.
    #[serde(default)]
    bind_dn: Option<String>,
    /// The service account's password.
    #[serde(default)]
    bind_password: Option<Secret>,
    /// An RFC 4515 filter every user must also match, such as `(objectClass=person)`.
    #[serde(default)]
    search_filter: Option<String>,
    /// A header that carries the user name to the upstream.
    #[serde(default)]
    forward_username_header: Option<String>,
    /// Remove `Authorization` before the upstream sees it. Default `true`.
    #[serde(default = "yes")]
    remove_authorization: bool,
    /// Seconds a success is kept, 0 to 3600. Default 0: no cache.
    #[serde(default)]
    cache_secs: Option<u64>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    max_concurrent: Option<u32>,
}

fn yes() -> bool {
    true
}

/// What outlives a snapshot push.
#[derive(Debug)]
struct Runtime {
    permits: Semaphore,
    cache: Mutex<Cache<Arc<str>>>,
}

#[derive(Debug)]
struct Parts {
    endpoint: Endpoint,
    base_dn: Box<str>,
    attribute: Box<str>,
    bind_dn: Option<Box<str>>,
    bind_password: Option<Secret>,
    search_filter: Option<Filter>,
    filter_text: Option<Box<str>>,
    forward: Option<HeaderName>,
    remove_authorization: bool,
    cache_secs: u64,
    runtime: Arc<Runtime>,
    fingerprint: u64,
}

/// A compiled `ldap_auth` middleware.
#[derive(Debug)]
pub struct LdapAuth(Box<Parts>);

/// What a request keeps of its stage.
#[derive(Debug, Default)]
pub struct State {
    /// The directory accepted the user.
    identified: bool,
}

fn invalid(message: impl std::fmt::Display) -> Invalid {
    Invalid::new("invalid_middleware", format!("ldap_auth: {message}"))
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

fn text_ok(text: &str) -> bool {
    !text.is_empty() && text.len() <= MAX_TEXT && !text.chars().any(char::is_control)
}

/// Whether `authority` (`host`, `host:port`, `[v6]`, `[v6]:port`) names a port.
fn has_port(authority: &str) -> bool {
    match authority.rsplit_once(':') {
        Some((head, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            !head.starts_with('[') || head.ends_with(']')
        }
        _ => false,
    }
}

/// The `http://` or `https://` URL the shared URL checks read for an LDAP address, and whether
/// the address is TLS.
fn http_form(address: &str) -> Result<(String, bool), Invalid> {
    let (tls, rest, port) = if let Some(rest) = address.strip_prefix("ldaps://") {
        (true, rest, 636)
    } else if let Some(rest) = address.strip_prefix("ldap://") {
        (false, rest, 389)
    } else {
        return Err(invalid(
            "`address` is `ldap://host[:port]` or `ldaps://host[:port]`",
        ));
    };
    if rest.is_empty() || rest.contains(['/', '?', '#', '@']) {
        return Err(invalid(
            "`address` is a host and an optional port, with no path, query or credentials",
        ));
    }
    let scheme = if tls { "https" } else { "http" };
    let authority = if has_port(rest) {
        rest.to_owned()
    } else {
        format!("{rest}:{port}")
    };
    Ok((format!("{scheme}://{authority}"), tls))
}

/// How an exchange ended when it did not succeed.
#[derive(Debug)]
enum Fail {
    /// The directory said the credentials are not good.
    Rejected,
    /// Anything else.
    Unavailable(String),
}

fn unavailable(why: impl Into<String>) -> Fail {
    Fail::Unavailable(why.into())
}

/// One connection and the messages read from it so far.
struct Conn<S> {
    stream: S,
    buffer: Vec<u8>,
    /// The read buffer, on the heap so it does not swell every future that awaits a read.
    chunk: Box<[u8]>,
    next_id: i32,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Conn<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            buffer: Vec::new(),
            chunk: vec![0; 4096].into_boxed_slice(),
            next_id: 1,
        }
    }

    fn id(&mut self) -> i32 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    async fn send(&mut self, bytes: &[u8]) -> Result<(), Fail> {
        self.stream
            .write_all(bytes)
            .await
            .map_err(|err| unavailable(format!("write: {err}")))
    }

    /// The next message of the directory.
    async fn next(&mut self) -> Result<Response, Fail> {
        loop {
            match ber::decode_response(&self.buffer) {
                Ok(Some((response, used))) => {
                    self.buffer.drain(..used);
                    return Ok(response);
                }
                Ok(None) => {}
                Err(err) => return Err(unavailable(format!("answer: {err}"))),
            }
            if self.buffer.len() > MAX_MESSAGE {
                return Err(unavailable("answer is over the limit"));
            }
            match self.stream.read(&mut self.chunk).await {
                Ok(0) => return Err(unavailable("the directory closed the connection")),
                Ok(read) => self.buffer.extend_from_slice(&self.chunk[..read]),
                Err(err) => return Err(unavailable(format!("read: {err}"))),
            }
        }
    }

    /// Binds as `dn` and returns the result code.
    async fn bind(&mut self, dn: &str, password: &[u8]) -> Result<u32, Fail> {
        let id = self.id();
        self.send(&ber::encode_bind_request(id, dn, password))
            .await?;
        match self.next().await? {
            Response::Bind { message_id, result } if message_id == id => Ok(result.code),
            _ => Err(unavailable("the answer to a bind is not its BindResponse")),
        }
    }

    /// Searches `base` and returns the entries' DNs and the result code.
    async fn search(&mut self, base: &str, filter: &Filter) -> Result<(Vec<String>, u32), Fail> {
        let id = self.id();
        self.send(&ber::encode_search_request(id, base, filter, SEARCH_LIMIT))
            .await?;
        let mut found = Vec::new();
        loop {
            match self.next().await? {
                Response::SearchEntry { message_id, dn } if message_id == id => {
                    found.push(dn);
                    if found.len() > usize::try_from(SEARCH_LIMIT).unwrap_or(2) + 1 {
                        return Err(unavailable("the search returned more than its limit"));
                    }
                }
                Response::SearchDone { message_id, result } if message_id == id => {
                    return Ok((found, result.code));
                }
                _ => return Err(unavailable("unexpected message during a search")),
            }
        }
    }

    /// Tells the directory the conversation is over; the connection closes when `self` drops.
    async fn unbind(mut self) {
        let id = self.id();
        let _ = self.send(&ber::encode_unbind_request(id)).await;
        let _ = self.stream.shutdown().await;
    }
}

/// A bind result as the verdict on the user's credentials.
fn verdict(code: u32) -> Result<(), Fail> {
    match code {
        SUCCESS => Ok(()),
        INVALID_CREDENTIALS => Err(Fail::Rejected),
        other => Err(unavailable(format!("bind answered result code {other}"))),
    }
}

impl LdapAuth {
    /// Gives the stage the resolver its host name (when `address` has one) is resolved with.
    pub(crate) fn bind(&mut self, resolver: &Resolver) {
        self.0.endpoint.bind(resolver);
    }

    /// Refuses a check that could never be charged to the tenant.
    ///
    /// # Errors
    ///
    /// `invalid_middleware` naming the tenant, the bytes a check needs and the budget.
    pub(crate) fn check_budget(&self, tenant: &str, max_buffer_bytes: u64) -> Result<(), Invalid> {
        if max_buffer_bytes >= CHARGE {
            return Ok(());
        }
        Err(invalid(format!(
            "tenant {tenant} has max_buffer_bytes {max_buffer_bytes}, below the {CHARGE} bytes one directory check reserves; raise the budget"
        ))
        .with("tenant", tenant)
        .with("needed_bytes", CHARGE)
        .with("max_buffer_bytes", max_buffer_bytes))
    }

    /// The exchange with the directory for `user` and `password`.
    async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        conn: &mut Conn<S>,
        user: &str,
        password: &str,
    ) -> Result<(), Fail> {
        let parts = &*self.0;
        let (Some(service), Some(service_password)) = (&parts.bind_dn, &parts.bind_password) else {
            let dn = format!(
                "{}={},{}",
                parts.attribute,
                ber::escape_dn_value(user),
                parts.base_dn
            );
            return verdict(conn.bind(&dn, password.as_bytes()).await?);
        };
        match conn
            .bind(service, service_password.expose().as_bytes())
            .await?
        {
            SUCCESS => {}
            other => {
                return Err(unavailable(format!(
                    "the service account bind answered result code {other}"
                )));
            }
        }
        let wanted = Filter::Equal {
            attribute: parts.attribute.to_string(),
            value: user.as_bytes().to_vec(),
        };
        let filter = match &parts.search_filter {
            Some(extra) => Filter::And(vec![wanted, extra.clone()]),
            None => Filter::And(vec![wanted]),
        };
        let (entries, code) = conn.search(&parts.base_dn, &filter).await?;
        if code != SUCCESS && code != SIZE_LIMIT_EXCEEDED {
            return Err(unavailable(format!(
                "the search answered result code {code}"
            )));
        }
        let [dn] = entries.as_slice() else {
            return Err(Fail::Rejected);
        };
        verdict(conn.bind(dn, password.as_bytes()).await?)
    }

    /// Checks `user` and `password` with the directory, on a connection of its own.
    async fn check(
        &self,
        cx: &RequestCx<'_>,
        budget: &Arc<TenantBudget>,
        user: &str,
        password: &str,
    ) -> Result<(), AppError> {
        let _permit = self
            .0
            .runtime
            .permits
            .try_acquire()
            .map_err(|_| AppError::IdpSaturated)?;
        let _charge = budget.charge(CHARGE).ok_or(AppError::IdpSaturated)?;
        let route = self.0.endpoint.route(cx.policy, cx.app.tenant());
        let wait: Duration = self.0.endpoint.timeout();
        let outcome = timeout(wait, async {
            let stream = cx
                .auth
                .dial(&route, wait)
                .await
                .map_err(|why| unavailable(format!("dial: {why}")))?;
            let mut conn = Conn::new(stream);
            let outcome = self.exchange(&mut conn, user, password).await;
            conn.unbind().await;
            outcome
        })
        .await
        .unwrap_or_else(|_| Err(unavailable("timed out")));
        match outcome {
            Ok(()) => Ok(()),
            Err(Fail::Rejected) => Err(AppError::LdapUnauthorized),
            Err(Fail::Unavailable(why)) => {
                tracing::warn!(app = cx.app.id(), %why, "ldap check failed");
                Err(AppError::LdapUnavailable)
            }
        }
    }

    /// The user a request signs in as.
    async fn authenticate(&self, cx: &RequestCx<'_>) -> Result<Arc<str>, AppError> {
        let mut values = cx
            .session
            .req_header()
            .headers
            .get_all(http::header::AUTHORIZATION)
            .iter();
        let found = match (values.next(), values.next()) {
            (Some(value), None) => credentials(value.as_bytes()),
            _ => None,
        };
        // An empty password is refused here, before any call: a bind with a DN and no password
        // is "unauthenticated" (RFC 4513) and many servers answer it with success.
        let Some((user, password)) = found.filter(|(user, password)| {
            !user.is_empty() && !password.is_empty() && !user.chars().any(char::is_control)
        }) else {
            return Err(AppError::LdapUnauthorized);
        };
        let key: [u8; 32] = digest(&SHA256, format!("{user}:{password}").as_bytes())
            .as_ref()
            .try_into()
            .unwrap_or_default();
        if self.0.cache_secs > 0
            && let Some(hit) = self
                .0
                .runtime
                .cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&key, unix_ms())
        {
            return Ok(hit);
        }
        // No budget for the tenant means nothing to charge the check to: closed.
        let budget = cx.tenant.ok_or(AppError::IdpSaturated)?;
        self.check(cx, budget, &user, &password).await?;
        let user: Arc<str> = user.into();
        if self.0.cache_secs > 0 {
            let now = unix_ms();
            self.0
                .runtime
                .cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .put(
                    key,
                    Arc::clone(&user),
                    now.saturating_add(self.0.cache_secs * 1000),
                    now,
                );
        }
        Ok(user)
    }
}

impl Kind for LdapAuth {
    type State = State;

    fn compile(declared: &Declared, cx: &mut CompileCx<'_>) -> Result<Self, Invalid> {
        let config: Config =
            serde_json::from_value(Value::Object(declared.config.clone())).map_err(invalid)?;
        let (http, _tls) = http_form(&config.address)?;
        let endpoint = Endpoint::compile(
            cx.app,
            &Settings {
                kind: "ldap_auth",
                field: "address",
                address: &http,
                transport: config.transport.as_deref(),
                timeout_ms: config.timeout_ms,
                max_concurrent: config.max_concurrent,
                default_concurrent: DEFAULT_MAX_CONCURRENT,
            },
        )?;
        if !text_ok(&config.base_dn) {
            return Err(invalid(
                "`base_dn` is not empty and has no control character",
            ));
        }
        if config.attribute.is_empty()
            || config.attribute.len() > 64
            || !config
                .attribute
                .starts_with(|c: char| c.is_ascii_alphabetic())
            || !config
                .attribute
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(invalid(
                "`attribute` is a name of letters, digits and `-` that starts with a letter",
            ));
        }
        match (&config.bind_dn, &config.bind_password) {
            (Some(dn), Some(password)) => {
                if !text_ok(dn) || !text_ok(password.expose()) {
                    return Err(invalid(
                        "`bind_dn` and `bind_password` are not empty and have no control character",
                    ));
                }
            }
            (None, None) => {
                if config.search_filter.is_some() {
                    return Err(invalid(
                        "`search_filter` is for search mode: set `bind_dn` and `bind_password` too",
                    ));
                }
            }
            _ => {
                return Err(invalid(
                    "`bind_dn` and `bind_password` are set together (search mode) or not at all (direct mode)",
                ));
            }
        }
        let search_filter = match &config.search_filter {
            None => None,
            Some(text) => {
                if !text.starts_with('(') {
                    return Err(invalid(
                        "`search_filter` is a parenthesized RFC 4515 filter",
                    ));
                }
                // The stage ANDs the user filter with the attribute match, one level deeper.
                ber::parse_filter(&format!("(&{text})"))
                    .map_err(|err| invalid(format!("`search_filter`: {err}")))?;
                Some(
                    ber::parse_filter(text)
                        .map_err(|err| invalid(format!("`search_filter`: {err}")))?,
                )
            }
        };
        let forward = config
            .forward_username_header
            .as_deref()
            .map(|raw| {
                let name = HeaderName::from_bytes(raw.as_bytes()).map_err(|_| {
                    invalid(format!(
                        "`forward_username_header`: {raw:?} is not a header name"
                    ))
                })?;
                if forward_auth::reserved(&name)
                    || name == http::header::AUTHORIZATION
                    || name == http::header::COOKIE
                {
                    return Err(invalid(format!(
                        "`forward_username_header`: {name} cannot carry a user name"
                    )));
                }
                Ok(name)
            })
            .transpose()?;
        let cache_secs = config.cache_secs.unwrap_or(0);
        if cache_secs > MAX_CACHE_SECS {
            return Err(invalid(format!("`cache_secs` is in 0..={MAX_CACHE_SECS}")));
        }
        let permits = endpoint.permits();
        Ok(Self(Box::new(Parts {
            endpoint,
            base_dn: config.base_dn.into(),
            attribute: config.attribute.into(),
            bind_dn: config.bind_dn.map(Into::into),
            bind_password: config.bind_password,
            search_filter,
            filter_text: config.search_filter.map(Into::into),
            forward,
            remove_authorization: config.remove_authorization,
            cache_secs,
            runtime: Arc::new(Runtime {
                permits,
                cache: Mutex::new(Cache::new(MAX_CACHE)),
            }),
            fingerprint: state::fingerprint(declared),
        })))
    }

    async fn request(&self, cx: &mut RequestCx<'_>, state: &mut State) -> pingora::Result<Flow> {
        // Whatever follows, a client cannot name its own user.
        if let Some(name) = &self.0.forward {
            cx.session.req_header_mut().remove_header(name);
        }
        match self.authenticate(cx).await {
            Ok(user) => {
                let request = cx.session.req_header_mut();
                if let Some(name) = &self.0.forward
                    && let Ok(value) = HeaderValue::from_str(&user)
                {
                    request.insert_header(name.clone(), value)?;
                }
                if self.0.remove_authorization {
                    request.remove_header(&http::header::AUTHORIZATION);
                }
                let mut claims = Map::new();
                claims.insert("sub".to_owned(), Value::from(&*user));
                cx.claims = Some(claims);
                state.identified = true;
                Ok(Flow::Continue)
            }
            Err(err) => {
                *cx.capacity_refusal = err.is_capacity_refusal();
                *cx.reason = Some(err.log_reason());
                if matches!(err, AppError::LdapUnauthorized) {
                    challenge::refuse(cx, &err, CHALLENGE).await?;
                } else {
                    crate::respond::write_error(cx.session, &err).await?;
                }
                Ok(Flow::Respond)
            }
        }
    }

    /// Dropping the middleware lets everyone in; every other relaxation admits a user who was
    /// refused before, or exposes the password on the wire.
    fn posture(&self, new: Option<&Self>) -> Vec<&'static str> {
        let Some(new) = new else {
            return vec![kind::REMOVED];
        };
        let (old, now) = (&*self.0, &*new.0);
        let mut kinds = Vec::new();
        if !old.endpoint.same_url(&now.endpoint)
            || old.base_dn != now.base_dn
            || old.attribute != now.attribute
        {
            kinds.push(kind::DIRECTORY_CHANGED);
        }
        if !now.endpoint.is_tls() && old.endpoint.is_tls() {
            kinds.push(kind::PLAINTEXT);
        }
        if old.filter_text.is_some() && old.filter_text != now.filter_text {
            kinds.push(kind::SCOPE_LOOSENED);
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

    /// The header the user name is copied into, and `Authorization` when it is not removed.
    fn carries_identity(&self, name: &HeaderName) -> bool {
        self.0.forward.as_ref() == Some(name)
            || (!self.0.remove_authorization && name == http::header::AUTHORIZATION)
    }

    /// What the stage checks; never a password.
    fn describe(&self) -> Value {
        let parts = &*self.0;
        let scheme = if parts.endpoint.is_tls() {
            "ldaps"
        } else {
            "ldap"
        };
        json!({
            "address": format!("{scheme}://{}", parts.endpoint.authority()),
            "transport": parts.endpoint.transport_name(),
            "base_dn": parts.base_dn,
            "attribute": parts.attribute,
            "mode": if parts.bind_dn.is_some() { "search" } else { "direct" },
            "bind_dn": parts.bind_dn,
            "search_filter": parts.filter_text,
            "forward_username_header": parts.forward.as_ref().map(HeaderName::as_str),
            "remove_authorization": parts.remove_authorization,
            "cache_secs": parts.cache_secs,
            "timeout_ms": u64::try_from(parts.endpoint.timeout().as_millis()).unwrap_or(u64::MAX),
            "max_concurrent": parts.endpoint.max_concurrent(),
        })
    }
}

/// The permits and cached successes of every `ldap_auth` middleware of the live table, kept by
/// the shared [`state::Registry`] and settled at the swap site.
#[derive(Debug, Default)]
pub(crate) struct Registry(state::Registry<Runtime>);

impl Registry {
    /// See [`state::Registry::settle`].
    pub(crate) fn settle(&self, apps: &mut [CompiledApp]) {
        self.0.settle(apps, |stage| match stage {
            super::Stage::LdapAuth(auth) => Some((auth.0.fingerprint, &mut auth.0.runtime)),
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
            "transports": [{"name": "t", "type": "servers_transport", "server_name": "ldap.internal"}],
        }))
        .expect("app")
    }

    fn compile(config: &Value) -> Result<LdapAuth, Invalid> {
        let mut declared = json!({"name": "ldap", "type": "ldap_auth"});
        if let (Some(object), Some(extra)) = (declared.as_object_mut(), config.as_object()) {
            object.extend(extra.clone());
        }
        let declared: Declared = serde_json::from_value(declared).expect("declared");
        let app = app();
        let mut compiler = engine::Compiler::default();
        LdapAuth::compile(
            &declared,
            &mut CompileCx {
                app: &app,
                engine: &mut compiler,
                portal: None,
            },
        )
    }

    fn with(extra: &Value) -> Value {
        let mut config = json!({
            "address": "ldap://10.0.0.7:389",
            "base_dn": "ou=people,dc=example,dc=com", "attribute": "uid",
        });
        if let (Some(object), Some(extra)) = (config.as_object_mut(), extra.as_object()) {
            object.extend(extra.clone());
        }
        config
    }

    #[test]
    fn ldap_auth_invalid_config_rejected() {
        for (bad, config, names) in [
            (
                "http address",
                with(&json!({"address": "http://10.0.0.7"})),
                "`address` is `ldap://host[:port]` or `ldaps://host[:port]`",
            ),
            (
                "path",
                with(&json!({"address": "ldap://10.0.0.7/dc=x"})),
                "`address` is a host and an optional port, with no path",
            ),
            (
                "credentials",
                with(&json!({"address": "ldap://u:p@10.0.0.7"})),
                "no path, query or credentials",
            ),
            (
                "no base",
                with(&json!({"base_dn": ""})),
                "`base_dn` is not empty",
            ),
            (
                "attribute",
                with(&json!({"attribute": "u id"})),
                "`attribute` is a name of letters, digits and `-`",
            ),
            (
                "attribute digit first",
                with(&json!({"attribute": "1uid"})),
                "`attribute` is a name of letters, digits and `-`",
            ),
            (
                "bind_dn alone",
                with(&json!({"bind_dn": "cn=svc,dc=x"})),
                "`bind_dn` and `bind_password` are set together",
            ),
            (
                "password alone",
                with(&json!({"bind_password": "x"})),
                "`bind_dn` and `bind_password` are set together",
            ),
            (
                "filter in direct mode",
                with(&json!({"search_filter": "(a=b)"})),
                "`search_filter` is for search mode",
            ),
            (
                "bad filter",
                with(&json!({"bind_dn": "cn=s", "bind_password": "x", "search_filter": "(a>=1)"})),
                "`search_filter`: invalid LDAP filter",
            ),
            (
                "unparenthesized filter",
                with(&json!({"bind_dn": "cn=s", "bind_password": "x", "search_filter": "a=b"})),
                "`search_filter` is a parenthesized RFC 4515 filter",
            ),
            (
                "forward Authorization",
                with(&json!({"forward_username_header": "authorization"})),
                "`forward_username_header`: authorization cannot carry a user name",
            ),
            (
                "cache",
                with(&json!({"cache_secs": 3601})),
                "`cache_secs` is in 0..=3600",
            ),
            (
                "starttls",
                with(&json!({"starttls": true})),
                "unknown field `starttls`",
            ),
            (
                "transport with plain ldap",
                with(&json!({"transport": "t"})),
                "the transport sets TLS options and `address` is not a TLS address",
            ),
            (
                "unknown transport",
                with(&json!({"transport": "missing", "address": "ldaps://10.0.0.7"})),
                "transport missing is not declared by the app",
            ),
        ] {
            let err = compile(&config).expect_err(bad);
            assert!(err.message.contains(names), "{bad}: {}", err.message);
        }

        // The stage ANDs the user's filter with the attribute match, one level deeper: a filter
        // that nests 16 levels is refused now, not when the first user logs in.
        let nested =
            |levels: usize| format!("{}(a=b){}", "(&".repeat(levels - 1), ")".repeat(levels - 1));
        let searching = |filter: String| {
            with(&json!({"bind_dn": "cn=s", "bind_password": "x", "search_filter": filter}))
        };
        assert!(
            compile(&searching(nested(15))).is_ok(),
            "15 levels leave room for the wrapper"
        );
        let refused = compile(&searching(nested(16))).expect_err("16 levels do not");
        assert!(refused.message.contains("search_filter"), "{refused:?}");
        compile(&with(&json!({
            "address": "ldaps://ldap.internal", "transport": "t",
            "bind_dn": "cn=svc,dc=example,dc=com", "bind_password": "x",
            "search_filter": "(&(objectClass=person)(!(accountLocked=true)))",
            "forward_username_header": "x-forwarded-user", "cache_secs": 30,
        })))
        .expect("a full search-mode config compiles");
        compile(&with(&json!({}))).expect("direct mode compiles");
    }

    #[test]
    fn the_default_port_follows_the_scheme() {
        assert_eq!(http_form("ldap://h").expect("ok").0, "http://h:389");
        assert_eq!(http_form("ldaps://h").expect("ok").0, "https://h:636");
        assert_eq!(http_form("ldaps://h:1636").expect("ok").0, "https://h:1636");
        assert_eq!(http_form("ldap://[::1]").expect("ok").0, "http://[::1]:389");
        assert_eq!(
            http_form("ldap://[::1]:3389").expect("ok").0,
            "http://[::1]:3389"
        );
        let auth = compile(&with(&json!({"address": "ldaps://10.0.0.7"}))).expect("compiled");
        assert_eq!(auth.describe()["address"], "ldaps://10.0.0.7:636");
    }

    #[test]
    fn explain_shows_no_password_and_posture_names_plaintext_and_removal() {
        let secure = compile(&with(&json!({
            "address": "ldaps://10.0.0.7", "bind_dn": "cn=svc,dc=x", "bind_password": "s3cret-value",
            "search_filter": "(objectClass=person)",
        })))
        .expect("compiled");
        let shown = secure.describe().to_string();
        assert!(
            shown.contains("cn=svc,dc=x") && shown.contains("search"),
            "{shown}"
        );
        assert!(!shown.contains("s3cret-value"), "{shown}");
        assert_eq!(secure.posture(None), [kind::REMOVED]);
        let plain = compile(&with(&json!({
            "address": "ldap://10.0.0.7", "bind_dn": "cn=svc,dc=x", "bind_password": "s3cret-value",
            "cache_secs": 60,
        })))
        .expect("compiled");
        assert_eq!(
            secure.posture(Some(&plain)),
            [
                kind::DIRECTORY_CHANGED,
                kind::PLAINTEXT,
                kind::SCOPE_LOOSENED,
                kind::CACHE_LONGER
            ]
        );
        assert_eq!(
            plain.posture(Some(&secure)),
            [kind::DIRECTORY_CHANGED],
            "TLS is not a relaxation"
        );
    }

    #[test]
    fn a_verdict_tells_bad_credentials_from_a_broken_directory() {
        assert!(verdict(0).is_ok());
        assert!(matches!(verdict(49), Err(Fail::Rejected)));
        for code in [1, 32, 34, 50, 51, 52, 53] {
            assert!(matches!(verdict(code), Err(Fail::Unavailable(_))), "{code}");
        }
    }
}
