//! The `api_key` middleware: admits a request that presents one of a fixed list of keys.
//! Full reference: `docs/ref/mw-api-key.md`.
//!
//! ```json
//! { "name": "keys", "type": "api_key", "key_source": { "header": "x-api-key" },
//!   "keys": [ { "id": "ci-bot", "sha256": "<64 hex>", "claims": { "scope": "deploy" } } ],
//!   "remove_key": true, "forward_id_header": "x-api-key-id" }
//! ```
//!
//! The snapshot holds the SHA-256 of each key, never the key. A presented key is hashed and
//! compared with every entry (all of them, with no early exit, in constant time per entry), so
//! neither the answer's timing nor its text says how close a guess was. A missing or unknown key is
//! `401 {"error":"unauthorized"}` with `WWW-Authenticate: ApiKey realm="podgate"`.
//!
//! On success the request's claims ([`RequestCx::claims`]) are `{"sub": <id>, ...claims}`, for the
//! stages after this one (`opa`, `quota`); the key is removed from the request unless
//! `remove_key` is `false`; and `forward_id_header` carries the id, after the client's own copy of
//! that header was removed.

use std::collections::BTreeSet;

use aws_lc_rs::digest::{SHA256, digest};
use http::{HeaderName, HeaderValue};
use pingora::http::RequestHeader;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use subtle::ConstantTimeEq as _;

use super::forward_auth;
use super::jwt_auth::strip_query_params;
use super::portal::pin::Login;
use super::{CompileCx, Flow, Kind, RequestCx, challenge};
use crate::compile::Invalid;
use crate::error::AppError;
use podgate_model::Declared;

/// The most keys of one stage.
const MAX_KEYS: usize = 10_000;
/// The longest key a request may present; a longer value is not a key.
const MAX_KEY_BYTES: usize = 4096;
/// The longest key id, header name or query parameter name.
const MAX_NAME: usize = 128;
/// The challenge of the `401`.
const CHALLENGE: &str = "ApiKey realm=\"podgate\"";

/// Posture change kinds this middleware reports, see [`Kind::posture`].
pub mod kind {
    /// The middleware is gone: requests no longer need a key.
    pub const REMOVED: &str = "api_key_removed";
    /// A key that the stage did not accept before is accepted now.
    pub const KEYS_ADDED: &str = "api_key_added_keys";
}

/// Where the key is read from: exactly one field is set.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SourceConfig {
    /// A request header that holds the key.
    #[serde(default)]
    header: Option<String>,
    /// A query parameter that holds the key.
    #[serde(default)]
    query: Option<String>,
    /// `true`: the key is the token of `Authorization: Bearer`.
    #[serde(default)]
    bearer: Option<bool>,
}

/// One accepted key.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct KeyConfig {
    /// A name for the key, unique in the stage. It becomes the `sub` claim.
    id: String,
    /// The lower-case hex SHA-256 of the key.
    sha256: String,
    /// Claims added to the request's claims when this key is presented.
    #[serde(default)]
    claims: Map<String, Value>,
}

/// The configuration of an `api_key` middleware.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    /// Where the key is read from: exactly one of `header`, `query` or `bearer`. Not named `source`,
    /// which the rate limit kinds use for a different shape (the CRD generator keeps the value
    /// limits of a field name only while every kind describes it alike).
    key_source: SourceConfig,
    /// 1 to 10000 keys.
    keys: Vec<KeyConfig>,
    /// Remove the key from the request before the upstream sees it. Default `true`.
    #[serde(default = "yes")]
    remove_key: bool,
    /// A header that carries the key's id to the upstream.
    #[serde(default)]
    forward_id_header: Option<String>,
}

fn yes() -> bool {
    true
}

/// Where a compiled stage reads the key.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    Header(HeaderName),
    Query(Box<str>),
    Bearer,
}

#[derive(Debug)]
struct Parts {
    source: Source,
    ids: Box<[Box<str>]>,
    hashes: Box<[[u8; 32]]>,
    claims: Box<[Map<String, Value>]>,
    remove_key: bool,
    forward_id: Option<HeaderName>,
}

/// A compiled `api_key` middleware.
#[derive(Debug)]
pub struct ApiKey(Box<Parts>);

/// What a request keeps of its `api_key` stage.
#[derive(Debug, Default)]
pub struct State {
    /// A key was accepted.
    identified: bool,
}

fn invalid(message: impl std::fmt::Display) -> Invalid {
    Invalid::new("invalid_middleware", format!("api_key: {message}"))
}

fn plain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn header_name(raw: &str, field: &str) -> Result<HeaderName, Invalid> {
    let name = HeaderName::from_bytes(raw.as_bytes())
        .map_err(|_| invalid(format!("`{field}`: {raw:?} is not a header name")))?;
    if forward_auth::reserved(&name) || name == http::header::AUTHORIZATION {
        return Err(invalid(format!(
            "`{field}`: {name} cannot carry a key (use `bearer` for Authorization; the other reserved names frame the message or are written by podgate)"
        )));
    }
    Ok(name)
}

fn hash_of(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0_u8; 32];
    for (slot, pair) in out.iter_mut().zip(hex.as_bytes().as_chunks::<2>().0) {
        let text = std::str::from_utf8(pair).ok()?;
        *slot = u8::from_str_radix(text, 16).ok()?;
    }
    Some(out)
}

impl ApiKey {
    /// The key a request presents, when it presents exactly one.
    fn presented<'a>(&self, request: &'a RequestHeader) -> Option<std::borrow::Cow<'a, [u8]>> {
        use std::borrow::Cow;
        let key: Cow<'a, [u8]> = match &self.0.source {
            Source::Header(name) => {
                let mut values = request.headers.get_all(name).iter();
                let value = values.next()?;
                if values.next().is_some() {
                    return None;
                }
                Cow::Borrowed(value.as_bytes())
            }
            Source::Query(name) => {
                let mut found = request
                    .uri
                    .query()?
                    .split('&')
                    .filter_map(|piece| form_urlencoded::parse(piece.as_bytes()).next())
                    .filter(|(written, _)| **written == **name);
                let (_, value) = found.next()?;
                if found.next().is_some() {
                    return None;
                }
                Cow::Owned(value.into_owned().into_bytes())
            }
            Source::Bearer => {
                let mut values = request.headers.get_all(http::header::AUTHORIZATION).iter();
                let value = values.next()?.as_bytes();
                if values.next().is_some() {
                    return None;
                }
                let (scheme, rest) = value.split_at_checked(6)?;
                if !scheme.eq_ignore_ascii_case(b"bearer") {
                    return None;
                }
                Cow::Borrowed(rest.strip_prefix(b" ")?.trim_ascii())
            }
        };
        (!key.is_empty() && key.len() <= MAX_KEY_BYTES).then_some(key)
    }

    /// The index of the entry whose hash is `key`'s. Every entry is compared: no early exit.
    fn lookup(&self, key: &[u8]) -> Option<usize> {
        let hash = digest(&SHA256, key);
        let mut found = None;
        for (index, known) in self.0.hashes.iter().enumerate() {
            if bool::from(known.as_slice().ct_eq(hash.as_ref())) {
                found = Some(index);
            }
        }
        found
    }

    /// Removes the key from `request`.
    fn strip(&self, request: &mut RequestHeader) {
        match &self.0.source {
            Source::Header(name) => {
                request.remove_header(name);
            }
            Source::Query(name) => strip_query_params(request, |written| written == &**name),
            Source::Bearer => {
                request.remove_header(&http::header::AUTHORIZATION);
            }
        }
    }

    /// The query parameter or header a key is read from, for the sinks that must not show it.
    pub(super) fn credential_places(&self) -> (Option<&str>, Option<&HeaderName>) {
        match &self.0.source {
            Source::Query(name) => (Some(name), None),
            Source::Header(name) => (None, Some(name)),
            Source::Bearer => (None, None),
        }
    }
}

impl Kind for ApiKey {
    type State = State;

    fn compile(declared: &Declared, _cx: &mut CompileCx<'_>) -> Result<Self, Invalid> {
        let config: Config =
            serde_json::from_value(Value::Object(declared.config.clone())).map_err(invalid)?;
        let source = match (
            &config.key_source.header,
            &config.key_source.query,
            config.key_source.bearer,
        ) {
            (Some(name), None, None) => Source::Header(header_name(name, "key_source.header")?),
            (None, Some(name), None) => {
                if !plain(name) {
                    return Err(invalid(
                        "`key_source.query` is a parameter name of letters, digits, `_`, `-` and `.`",
                    ));
                }
                Source::Query(name.as_str().into())
            }
            (None, None, Some(true)) => Source::Bearer,
            _ => {
                return Err(invalid(
                    "`key_source` is exactly one of `{\"header\": name}`, `{\"query\": name}` or `{\"bearer\": true}`",
                ));
            }
        };
        if config.keys.is_empty() || config.keys.len() > MAX_KEYS {
            return Err(invalid(format!("`keys` holds 1 to {MAX_KEYS} entries")));
        }
        let forward_id = config
            .forward_id_header
            .as_deref()
            .map(|name| header_name(name, "forward_id_header"))
            .transpose()?;
        if let (Some(forward), Source::Header(read)) = (&forward_id, &source)
            && forward == read
        {
            return Err(invalid(
                "`forward_id_header` is the header the key is read from",
            ));
        }
        let mut ids: Vec<Box<str>> = Vec::with_capacity(config.keys.len());
        let mut hashes: Vec<[u8; 32]> = Vec::with_capacity(config.keys.len());
        let mut claims = Vec::with_capacity(config.keys.len());
        for key in config.keys {
            if !plain(&key.id) {
                return Err(invalid(
                    "a key `id` is 1 to 128 letters, digits, `_`, `-` and `.`",
                ));
            }
            if ids.iter().any(|known| **known == *key.id) {
                return Err(invalid(format!("duplicate key id {}", key.id)));
            }
            let hash = hash_of(&key.sha256).ok_or_else(|| {
                invalid(format!(
                    "key {}: `sha256` is 64 lower-case hex digits (the SHA-256 of the key)",
                    key.id
                ))
            })?;
            if hashes.contains(&hash) {
                return Err(invalid(format!(
                    "key {} has the same `sha256` as another key",
                    key.id
                )));
            }
            if key.claims.contains_key("sub") {
                return Err(invalid(format!(
                    "key {}: `claims` cannot set `sub`, which is the key's id",
                    key.id
                )));
            }
            ids.push(key.id.into());
            hashes.push(hash);
            claims.push(key.claims);
        }
        Ok(Self(Box::new(Parts {
            source,
            ids: ids.into(),
            hashes: hashes.into(),
            claims: claims.into(),
            remove_key: config.remove_key,
            forward_id,
        })))
    }

    async fn request(&self, cx: &mut RequestCx<'_>, state: &mut State) -> pingora::Result<Flow> {
        // Whatever follows, a client cannot name its own id.
        if let Some(name) = &self.0.forward_id {
            cx.session.req_header_mut().remove_header(name);
        }
        let found = self
            .presented(cx.session.req_header())
            .and_then(|key| self.lookup(&key));
        let Some(index) = found else {
            let err = AppError::ApiKeyUnauthorized;
            *cx.reason = Some(err.log_reason());
            challenge::refuse(cx, &err, CHALLENGE).await?;
            return Ok(Flow::Respond);
        };
        let request = cx.session.req_header_mut();
        if self.0.remove_key {
            self.strip(request);
        }
        let id = &*self.0.ids[index];
        if let Some(name) = &self.0.forward_id
            && let Ok(value) = HeaderValue::from_str(id)
        {
            request.insert_header(name.clone(), value)?;
        }
        let mut claims = Map::new();
        claims.insert("sub".to_owned(), Value::from(id));
        claims.extend(self.0.claims[index].clone());
        cx.claims = Some(claims);
        state.identified = true;
        Ok(Flow::Continue)
    }

    /// Dropping the middleware lets everyone in; a key that was not accepted before is trusted
    /// more.
    fn posture(&self, new: Option<&Self>) -> Vec<&'static str> {
        let Some(new) = new else {
            return vec![kind::REMOVED];
        };
        let before: BTreeSet<&[u8; 32]> = self.0.hashes.iter().collect();
        if new.0.hashes.iter().any(|hash| !before.contains(hash)) {
            vec![kind::KEYS_ADDED]
        } else {
            Vec::new()
        }
    }

    /// Every key is a credential no stage after this one verifies, so nothing about it can be
    /// pinned.
    fn login(&self) -> Option<Login> {
        Some(Login::Unpinnable)
    }

    fn identified(&self, state: &State) -> bool {
        state.identified
    }

    /// The header the id is copied into, and the header the key came in when it is not removed.
    fn carries_identity(&self, name: &HeaderName) -> bool {
        self.0.forward_id.as_ref() == Some(name)
            || (!self.0.remove_key
                && match &self.0.source {
                    Source::Header(used) => used == name,
                    Source::Bearer => name == http::header::AUTHORIZATION,
                    Source::Query(_) => false,
                })
    }

    /// What the stage checks; never a hash or a key.
    fn describe(&self) -> Value {
        let source = match &self.0.source {
            Source::Header(name) => json!({ "header": name.as_str() }),
            Source::Query(name) => json!({ "query": &**name }),
            Source::Bearer => json!({ "bearer": true }),
        };
        json!({
            "key_source": source,
            "keys": self.0.ids,
            "remove_key": self.0.remove_key,
            "forward_id_header": self.0.forward_id.as_ref().map(HeaderName::as_str),
        })
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::wasm as engine;

    fn sha256_hex(key: &str) -> String {
        digest(&SHA256, key.as_bytes())
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn app() -> podgate_model::App {
        serde_json::from_value(json!({
            "id": "a", "tenant": "t1", "declared_by": "test", "tls": {"mode": "acme"},
            "routers": [], "revisions": [],
        }))
        .expect("app")
    }

    fn compile(config: &Value) -> Result<ApiKey, Invalid> {
        let mut declared = json!({"name": "keys", "type": "api_key"});
        if let (Some(object), Some(extra)) = (declared.as_object_mut(), config.as_object()) {
            object.extend(extra.clone());
        }
        let declared: Declared = serde_json::from_value(declared).expect("declared");
        let app = app();
        let mut compiler = engine::Compiler::default();
        ApiKey::compile(
            &declared,
            &mut CompileCx {
                app: &app,
                engine: &mut compiler,
                portal: None,
            },
        )
    }

    fn good() -> Value {
        json!({
            "key_source": {"header": "x-api-key"},
            "keys": [
                {"id": "ci-bot", "sha256": sha256_hex("alpha"), "claims": {"scope": "deploy"}},
                {"id": "ops", "sha256": sha256_hex("beta")},
            ],
        })
    }

    fn with(extra: &Value) -> Value {
        let mut config = good();
        if let (Some(object), Some(extra)) = (config.as_object_mut(), extra.as_object()) {
            object.extend(extra.clone());
        }
        config
    }

    fn request(path: &str, headers: &[(&str, &str)]) -> RequestHeader {
        let mut request = RequestHeader::build("GET", path.as_bytes(), None).expect("request");
        for (name, value) in headers {
            request
                .insert_header((*name).to_owned(), *value)
                .expect("header");
        }
        request
    }

    #[test]
    fn api_key_invalid_config_rejected() {
        let hash = sha256_hex("alpha");
        let one_source = "`key_source` is exactly one of";
        let lower_hex = "64 lower-case hex digits";
        for (bad, needle, config) in [
            ("no source", one_source, with(&json!({"key_source": {}}))),
            (
                "two sources",
                one_source,
                with(&json!({"key_source": {"header": "x-key", "query": "key"}})),
            ),
            (
                "bearer false",
                one_source,
                with(&json!({"key_source": {"bearer": false}})),
            ),
            (
                "authorization header",
                "cannot carry a key",
                with(&json!({"key_source": {"header": "authorization"}})),
            ),
            (
                "reserved header",
                "cannot carry a key",
                with(&json!({"key_source": {"header": "host"}})),
            ),
            (
                "bad query name",
                "`key_source.query` is a parameter name",
                with(&json!({"key_source": {"query": "a b"}})),
            ),
            ("no keys", "`keys` holds 1 to", with(&json!({"keys": []}))),
            (
                "duplicate id",
                "duplicate key id",
                with(&json!({"keys": [
                    {"id": "a", "sha256": hash}, {"id": "a", "sha256": sha256_hex("b")}
                ]})),
            ),
            (
                "duplicate hash",
                "the same `sha256`",
                with(&json!({"keys": [
                    {"id": "a", "sha256": hash}, {"id": "b", "sha256": hash}
                ]})),
            ),
            (
                "upper-case hex",
                lower_hex,
                with(&json!({"keys": [{"id": "a", "sha256": hash.to_uppercase()}]})),
            ),
            (
                "short hash",
                lower_hex,
                with(&json!({"keys": [{"id": "a", "sha256": "abcd"}]})),
            ),
            (
                "sub claim",
                "cannot set `sub`",
                with(&json!({"keys": [{"id": "a", "sha256": hash, "claims": {"sub": "x"}}]})),
            ),
            ("unknown field", "unknown field", with(&json!({"nope": 1}))),
            (
                "forward header is the key header",
                "is the header the key is read from",
                with(&json!({"forward_id_header": "x-api-key"})),
            ),
        ] {
            let err = compile(&config).expect_err(bad);
            assert_eq!(err.code, "invalid_middleware", "{bad}");
            assert!(err.message.contains(needle), "{bad}: {}", err.message);
        }
        compile(&good()).expect("a good config compiles");
    }

    #[test]
    fn a_key_is_found_in_the_header_the_query_or_the_bearer_token() {
        let header = compile(&good()).expect("compiled");
        let found = |auth: &ApiKey, request: &RequestHeader| {
            auth.presented(request).and_then(|key| auth.lookup(&key))
        };
        assert_eq!(
            found(&header, &request("/", &[("x-api-key", "alpha")])),
            Some(0)
        );
        assert_eq!(
            found(&header, &request("/", &[("x-api-key", "beta")])),
            Some(1)
        );
        assert_eq!(
            found(&header, &request("/", &[("x-api-key", "nope")])),
            None
        );
        assert_eq!(found(&header, &request("/", &[])), None);
        assert_eq!(found(&header, &request("/", &[("x-api-key", "")])), None);

        let query = compile(&with(&json!({"key_source": {"query": "api_key"}}))).expect("compiled");
        assert_eq!(
            found(&query, &request("/p?a=1&api_key=alpha", &[])),
            Some(0)
        );
        assert_eq!(
            found(&query, &request("/p?api_key=al%70ha", &[])),
            Some(0),
            "decoded"
        );
        assert_eq!(
            found(&query, &request("/p?api_key=alpha&api_key=beta", &[])),
            None,
            "ambiguous"
        );

        let bearer = compile(&with(&json!({"key_source": {"bearer": true}}))).expect("compiled");
        assert_eq!(
            found(&bearer, &request("/", &[("authorization", "Bearer beta")])),
            Some(1)
        );
        assert_eq!(
            found(&bearer, &request("/", &[("authorization", "bearer  beta")])),
            Some(1)
        );
        assert_eq!(
            found(&bearer, &request("/", &[("authorization", "Basic YTpi")])),
            None
        );
    }

    #[test]
    fn removing_the_key_from_a_query_keeps_every_other_parameter_in_order() {
        let query = compile(&with(&json!({"key_source": {"query": "api_key"}}))).expect("compiled");
        let mut request = request("/p?b=2&api_key=alpha&a=1%202&c", &[]);
        query.strip(&mut request);
        assert_eq!(request.uri.to_string(), "/p?b=2&a=1%202&c");
        let mut only = request_with_only_key();
        query.strip(&mut only);
        assert_eq!(only.uri.to_string(), "/p");
    }

    fn request_with_only_key() -> RequestHeader {
        request("/p?api_key=alpha", &[])
    }

    #[test]
    fn explain_shows_the_ids_and_never_a_hash() {
        let auth = compile(&good()).expect("compiled");
        let shown = auth.describe().to_string();
        assert!(
            shown.contains("ci-bot") && shown.contains("x-api-key"),
            "{shown}"
        );
        assert!(!shown.contains(&sha256_hex("alpha")), "{shown}");
        assert!(!shown.contains("alpha"), "{shown}");
    }

    #[test]
    fn posture_names_a_removed_stage_and_an_added_key() {
        let old = compile(&good()).expect("compiled");
        assert_eq!(old.posture(None), [kind::REMOVED]);
        assert!(
            old.posture(Some(&compile(&good()).expect("same")))
                .is_empty()
        );
        let more = compile(&with(&json!({"keys": [
            {"id": "ci-bot", "sha256": sha256_hex("alpha")},
            {"id": "ops", "sha256": sha256_hex("beta")},
            {"id": "new", "sha256": sha256_hex("gamma")},
        ]})))
        .expect("compiled");
        assert_eq!(old.posture(Some(&more)), [kind::KEYS_ADDED]);
        let fewer = compile(&with(
            &json!({"keys": [{"id": "ops", "sha256": sha256_hex("beta")}]}),
        ))
        .expect("compiled");
        assert!(
            old.posture(Some(&fewer)).is_empty(),
            "fewer keys is stricter"
        );
    }
}
