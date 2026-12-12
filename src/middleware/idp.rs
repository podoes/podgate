//! The call to an identity provider's HTTP endpoint, shared by `oauth2_introspection` and
//! `oauth2_client_credentials`: a form `POST` through the bounded client of `forward_auth`.
//!
//! The endpoint is fixed configuration, dialled under the upstream address policy on every call. A
//! call holds one permit of the stage's `max_concurrent`, and its bytes are charged to the
//! tenant's buffer budget before the connection is made, like an `opa` call.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tokio::sync::Semaphore;

use super::forward_auth::{ALLOWANCE, Answer, Client, Parsed, REQUEST_LIMIT, Route, parse_url};
use crate::budget::TenantBudget;
use crate::compile::Invalid;
use crate::service::resolve::Resolver;
use crate::service::upstream_policy::UpstreamPolicy;
use crate::service::{Server, Transport};
use podgate_model::App;

/// The most bytes of an answer.
pub(super) const MAX_ANSWER: usize = 64 * 1024;
/// The longest `address` or `token_url`.
const MAX_ADDRESS: usize = 512;
/// The default time for one call.
pub(super) const DEFAULT_TIMEOUT_MS: u64 = 2_000;
/// The longest `timeout_ms`.
const MAX_TIMEOUT_MS: u64 = 10_000;
/// The largest `max_concurrent`.
const MAX_CONCURRENT: u32 = 4096;

/// Why a call produced no answer.
#[derive(Debug)]
pub(super) enum CallError {
    /// No room: the stage is at `max_concurrent`, or the tenant's buffer budget is full.
    Saturated,
    /// The call failed (no connection, refused by the address policy, timed out, a malformed
    /// answer, an answer over the cap, or a request over the limit).
    Failed(String),
}

/// What a call needs from the request it serves.
pub(super) struct Caller<'a> {
    pub(super) auth: &'a Client,
    pub(super) policy: &'a UpstreamPolicy,
    pub(super) budget: Option<&'a Arc<TenantBudget>>,
    pub(super) tenant: &'a str,
}

/// How a client proves who it is to the endpoint.
pub(super) enum ClientAuth<'a> {
    /// HTTP Basic with the form-encoded id and secret (RFC 6749 section 2.3.1).
    Basic { id: &'a str, secret: &'a str },
    /// No secret: nothing is sent here, the id goes in the form.
    None,
}

/// The compile-time settings of one endpoint.
pub(super) struct Settings<'a> {
    /// The kind's name, for messages: `oauth2_introspection`.
    pub(super) kind: &'static str,
    /// The field that holds the URL, for messages.
    pub(super) field: &'static str,
    pub(super) address: &'a str,
    pub(super) transport: Option<&'a str>,
    pub(super) timeout_ms: Option<u64>,
    pub(super) max_concurrent: Option<u32>,
    pub(super) default_concurrent: u32,
}

/// A compiled endpoint.
#[derive(Debug)]
pub(super) struct Endpoint {
    server: Server,
    resolver: Resolver,
    transport: Arc<Transport>,
    transport_name: Option<Box<str>>,
    host: Box<str>,
    target: Box<str>,
    timeout: Duration,
    max_concurrent: u32,
}

impl Endpoint {
    /// Reads and checks the settings of an endpoint.
    ///
    /// # Errors
    ///
    /// `invalid_middleware` (or `unknown_transport`) naming the kind and the field.
    pub(super) fn compile(app: &App, settings: &Settings<'_>) -> Result<Self, Invalid> {
        let kind = settings.kind;
        let invalid =
            |message: String| Invalid::new("invalid_middleware", format!("{kind}: {message}"));
        let Parsed {
            server,
            host,
            target,
        } = parse_url(settings.address, settings.field, MAX_ADDRESS).map_err(invalid)?;
        let transport = match settings.transport {
            None => Arc::new(Transport::default()),
            Some(name) => {
                let declared = app
                    .transports
                    .iter()
                    .find(|declared| &*declared.name == name)
                    .ok_or_else(|| {
                        Invalid::new(
                            "unknown_transport",
                            format!("{kind}: transport {name} is not declared by the app"),
                        )
                    })?;
                let transport = Transport::compile(declared)?;
                if !server.tls && transport.has_tls_settings() {
                    return Err(invalid(format!(
                        "the transport sets TLS options and `{}` is not a TLS address",
                        settings.field
                    )));
                }
                Arc::new(transport)
            }
        };
        let timeout_ms = settings.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
        if !(1..=MAX_TIMEOUT_MS).contains(&timeout_ms) {
            return Err(invalid(format!("`timeout_ms` is in 1..={MAX_TIMEOUT_MS}")));
        }
        let max_concurrent = settings
            .max_concurrent
            .unwrap_or(settings.default_concurrent);
        if !(1..=MAX_CONCURRENT).contains(&max_concurrent) {
            return Err(invalid(format!(
                "`max_concurrent` is in 1..={MAX_CONCURRENT}"
            )));
        }
        Ok(Self {
            server,
            resolver: Resolver::default(),
            transport,
            transport_name: settings.transport.map(Into::into),
            host,
            target,
            timeout: Duration::from_millis(timeout_ms),
            max_concurrent,
        })
    }

    /// Gives the endpoint the resolver its host name (when the URL has one) is resolved with.
    pub(super) fn bind(&mut self, resolver: &Resolver) {
        self.resolver = resolver.clone();
    }

    /// The permits of `max_concurrent`.
    pub(super) fn permits(&self) -> Semaphore {
        Semaphore::new(usize::try_from(self.max_concurrent).unwrap_or(usize::MAX))
    }

    /// The bytes one call charges to the tenant.
    fn charge() -> u64 {
        ALLOWANCE.saturating_add(u64::try_from(MAX_ANSWER).unwrap_or(u64::MAX))
    }

    /// Refuses a call that could never be charged: the tenant's whole `max_buffer_bytes` is below
    /// what one call reserves.
    ///
    /// # Errors
    ///
    /// `invalid_middleware` naming the tenant, the bytes a call needs and the budget.
    pub(super) fn check_budget(
        kind: &'static str,
        tenant: &str,
        max_buffer_bytes: u64,
    ) -> Result<(), Invalid> {
        let needed = Self::charge();
        if max_buffer_bytes >= needed {
            return Ok(());
        }
        Err(Invalid::new(
            "invalid_middleware",
            format!(
                "{kind}: tenant {tenant} has max_buffer_bytes {max_buffer_bytes}, below the {needed} bytes one call reserves; raise the budget"
            ),
        )
        .with("tenant", tenant)
        .with("needed_bytes", needed)
        .with("max_buffer_bytes", max_buffer_bytes))
    }

    /// The URL as written, without a query (it may carry a key), for explain.
    pub(super) fn display(&self) -> String {
        let scheme = if self.server.tls { "https" } else { "http" };
        let path = self.target.split('?').next().unwrap_or_default();
        format!("{scheme}://{}{path}", self.host)
    }

    /// The `host:port` of the server as written, for explain.
    pub(super) fn authority(&self) -> &str {
        &self.host
    }

    /// Whether the server is reached over TLS.
    pub(super) fn is_tls(&self) -> bool {
        self.server.tls
    }

    /// How to reach the server, for a caller that speaks its own protocol over [`Client::dial`].
    pub(super) fn route<'a>(&'a self, policy: &'a UpstreamPolicy, tenant: &'a str) -> Route<'a> {
        Route {
            server: &self.server,
            transport: &self.transport,
            resolver: &self.resolver,
            policy,
            tenant,
        }
    }

    /// The name of the transport, for explain.
    pub(super) fn transport_name(&self) -> Option<&str> {
        self.transport_name.as_deref()
    }

    /// The time one call may take, for explain.
    pub(super) fn timeout(&self) -> Duration {
        self.timeout
    }

    /// The most calls at once, for explain.
    pub(super) fn max_concurrent(&self) -> u32 {
        self.max_concurrent
    }

    /// Whether `other` calls the same URL.
    pub(super) fn same_url(&self, other: &Self) -> bool {
        self.server.url == other.server.url && self.target == other.target
    }

    /// Whether the transport of the call skips verifying the server's certificate.
    pub(super) fn skips_verification(&self) -> bool {
        self.server.tls && self.transport.insecure_skip_verify()
    }

    /// Posts `form` (an `application/x-www-form-urlencoded` body) and reads the answer.
    ///
    /// # Errors
    ///
    /// [`CallError`]: no room, or a failed call.
    pub(super) async fn post(
        &self,
        caller: &Caller<'_>,
        permits: &Semaphore,
        form: &str,
        client: &ClientAuth<'_>,
    ) -> Result<Answer, CallError> {
        // No budget for the tenant means nothing to charge the call to: closed.
        let budget = caller.budget.ok_or(CallError::Saturated)?;
        let _permit = permits.try_acquire().map_err(|_| CallError::Saturated)?;
        let _charge = budget.charge(Self::charge()).ok_or(CallError::Saturated)?;
        let request = self.request(form, client)?;
        let route = Route {
            server: &self.server,
            transport: &self.transport,
            resolver: &self.resolver,
            policy: caller.policy,
            tenant: caller.tenant,
        };
        caller
            .auth
            .call(&route, &request, MAX_ANSWER, self.timeout)
            .await
            .map_err(|why| CallError::Failed(why.to_string()))
    }

    fn request(&self, form: &str, client: &ClientAuth<'_>) -> Result<Vec<u8>, CallError> {
        let mut call = Vec::with_capacity(form.len() + self.target.len() + 320);
        call.extend_from_slice(b"POST ");
        call.extend_from_slice(self.target.as_bytes());
        call.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        call.extend_from_slice(self.host.as_bytes());
        call.extend_from_slice(b"\r\nConnection: close\r\nAccept: application/json\r\n");
        if let ClientAuth::Basic { id, secret } = client {
            call.extend_from_slice(b"Authorization: Basic ");
            call.extend_from_slice(basic(id, secret).as_bytes());
            call.extend_from_slice(b"\r\n");
        }
        call.extend_from_slice(
            format!(
                "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n",
                form.len()
            )
            .as_bytes(),
        );
        call.extend_from_slice(form.as_bytes());
        if call.len() > REQUEST_LIMIT {
            return Err(CallError::Failed("the request is over the limit".into()));
        }
        Ok(call)
    }
}

/// The value after `Basic `: the form-encoded id and secret, joined by `:`, in base64.
fn basic(id: &str, secret: &str) -> String {
    let encode = |text: &str| form_urlencoded::byte_serialize(text.as_bytes()).collect::<String>();
    STANDARD.encode(format!("{}:{}", encode(id), encode(secret)))
}

/// `id` and `secret` decoded from the value of an `Authorization: Basic` header, undoing the
/// form-encoding of RFC 6749 when the parts carry it. `None` for any other scheme or a value that
/// is not `id:secret`.
pub(super) fn basic_parts(value: &[u8]) -> Option<(String, String)> {
    let (scheme, rest) = value.split_at_checked(5)?;
    if !scheme.eq_ignore_ascii_case(b"basic") {
        return None;
    }
    let token = rest.strip_prefix(b" ")?.trim_ascii();
    let decoded = String::from_utf8(STANDARD.decode(token).ok()?).ok()?;
    let (id, secret) = decoded.split_once(':')?;
    Some((form_decode(id)?, form_decode(secret)?))
}

/// `part` with `+` as a space and `%XX` undone; a `%` that starts no hex pair stays as written.
fn form_decode(part: &str) -> Option<String> {
    let bytes = part.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        let hex = bytes
            .get(at + 1..at + 3)
            .and_then(|pair| std::str::from_utf8(pair).ok())
            .and_then(|pair| u8::from_str_radix(pair, 16).ok());
        match (byte, hex) {
            (b'%', Some(decoded)) => {
                out.push(decoded);
                at += 3;
            }
            (b'+', _) => {
                out.push(b' ');
                at += 1;
            }
            _ => {
                out.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// Answers kept until a time, by the SHA-256 of what they answer for, at most `cap` of them; a full
/// cache drops the entry that expires first.
#[derive(Debug)]
pub(super) struct Cache<V> {
    cap: usize,
    entries: std::collections::HashMap<[u8; 32], (V, u64)>,
}

impl<V: Clone> Cache<V> {
    /// An empty cache of at most `cap` entries.
    pub(super) fn new(cap: usize) -> Self {
        Self {
            cap,
            entries: std::collections::HashMap::new(),
        }
    }

    /// The value kept for `key`, unless it expired at or before `now_ms`.
    pub(super) fn get(&mut self, key: &[u8; 32], now_ms: u64) -> Option<V> {
        match self.entries.get(key) {
            Some((value, expires_ms)) if *expires_ms > now_ms => Some(value.clone()),
            Some(_) => {
                self.entries.remove(key);
                None
            }
            None => None,
        }
    }

    /// Keeps `value` for `key` until `expires_ms`.
    pub(super) fn put(&mut self, key: [u8; 32], value: V, expires_ms: u64, now_ms: u64) {
        let new = !self.entries.contains_key(&key);
        if new && self.entries.len() >= self.cap {
            self.entries.retain(|_, (_, expires)| *expires > now_ms);
        }
        if new && self.entries.len() >= self.cap {
            let soonest = self
                .entries
                .iter()
                .min_by_key(|(_, (_, expires))| *expires)
                .map(|(known, _)| *known);
            if let Some(soonest) = soonest {
                self.entries.remove(&soonest);
            }
        }
        self.entries.insert(key, (value, expires_ms));
    }

    /// How many entries are kept.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }
}

/// The form field `name` set to `value`, appended to `form`.
pub(super) fn push_field(form: &mut String, name: &str, value: &str) {
    if !form.is_empty() {
        form.push('&');
    }
    form.push_str(name);
    form.push('=');
    form.extend(form_urlencoded::byte_serialize(value.as_bytes()));
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn basic_credentials_are_form_encoded_and_decode_back() {
        let value = format!("Basic {}", basic("client id", "p@ss:w+rd"));
        assert_eq!(
            basic_parts(value.as_bytes()),
            Some(("client id".to_owned(), "p@ss:w+rd".to_owned()))
        );
        assert_eq!(basic("a", "b"), "YTpi");
        assert_eq!(basic_parts(b"Bearer YTpi"), None);
        assert_eq!(basic_parts(b"Basic !!!"), None);
        assert_eq!(basic_parts(b"Basic bm9jb2xvbg=="), None, "no colon");
    }

    #[test]
    fn the_cache_drops_the_entry_that_expires_first_when_full() {
        let mut cache = Cache::new(3);
        let key = |n: u8| [n; 32];
        cache.put(key(1), "a", 10_000, 1);
        cache.put(key(2), "b", 20_000, 1);
        cache.put(key(3), "c", 30_000, 1);
        cache.put(key(4), "d", 40_000, 1);
        assert_eq!(cache.len(), 3, "bounded");
        assert_eq!(cache.get(&key(1), 2), None, "the one expiring first went");
        assert_eq!(cache.get(&key(2), 2), Some("b"));
        assert_eq!(cache.get(&key(4), 2), Some("d"));
        assert_eq!(
            cache.get(&key(4), 40_000),
            None,
            "an expired entry is not served"
        );
        cache.put(key(2), "e", 50_000, 100);
        assert_eq!(
            cache.get(&key(2), 101),
            Some("e"),
            "a key is replaced, not added"
        );
        let mut full = Cache::new(2);
        full.put(key(1), 1, 5, 0);
        full.put(key(2), 2, 50, 0);
        full.put(key(3), 3, 60, 10);
        assert_eq!(full.len(), 2, "an expired entry makes room first");
        assert_eq!(full.get(&key(2), 11), Some(2), "so the live one stays");
    }

    #[test]
    fn form_fields_are_encoded_once() {
        let mut form = String::new();
        push_field(&mut form, "token", "a b&c=d");
        push_field(&mut form, "token_type_hint", "access_token");
        assert_eq!(form, "token=a+b%26c%3Dd&token_type_hint=access_token");
    }
}
