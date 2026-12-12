//! The `ai_gateway` middleware: one router becomes a unified OpenAI chat completions endpoint for
//! one provider. Full reference: `docs/ref/mw-ai-gateway.md`.
//!
//! ```json
//! { "name": "llm", "type": "ai_gateway", "provider": "anthropic", "credential": "anthropic-prod",
//!   "model": "claude-sonnet-4-5", "allow_model_override": false, "allowed_models": [] }
//! ```
//!
//! The gateway rewrites three things and nothing else: the path, the authorization header and the
//! `model` value. It never translates a body, so every provider here is reached through its own
//! OpenAI-compatible endpoint and the client sends and gets what that endpoint speaks. Several
//! providers are several routers, matched by path or by header.
//!
//! - **Served.** `POST /v1/chat/completions`. Anything else is `404`.
//! - **The model.** The client's when `allow_model_override` is set and it is in
//!   `allowed_models` (an empty list allows any); otherwise the configured `model`. A client
//!   that asks for a model it may not have, or a request with no model and none configured, is
//!   `400 {"error":"model not allowed"}`. A `model` key that appears twice is `400`: the
//!   gateway's view of the body must be the provider's.
//! - **The key.** A client's own `Authorization`, `api-key` and `x-api-key` never reach the
//!   provider. The operator's key (`AI_CREDENTIALS_FILE`, [`Credentials`]) goes in the header the
//!   provider expects, and only an app of a tenant the entry lists can name it.
//! - **The body.** Held whole (`buffering::hold_body`, at most 64 KiB), then the `model` value is
//!   replaced by splicing bytes, so every other byte reaches the provider as the client wrote it.
//!   The chunk hooks run in chain order, so an `ai_gateway` must come after an `ai_token_limit`
//!   of the same chain: the stage that adds `stream_options` hands its rewritten body on, and
//!   this one edits that. The other order would throw the model edit away, so the compiler
//!   refuses it.

pub(crate) mod credentials;

pub use credentials::{Credentials, LoadError};

use bytes::Bytes;
use http::header::{ACCEPT_ENCODING, AUTHORIZATION, CONTENT_LENGTH, HeaderName, HeaderValue};
use http::{Method, Uri};
use pingora::http::RequestHeader;
use serde::Deserialize;
use serde_json::{Value, json};

use super::ai_json::{Entry, entries};
use super::buffering::{self, declared_length, expects_continue};
use super::{CompileCx, Flow, Kind, Named, RequestCx, Stage};
use crate::budget::BufferGuard;
use crate::compile::{Invalid, Rejected};
use crate::error::AppError;
use crate::observe::tracing::GenAi;
use crate::respond;
use podgate_model::{App, Declared, Snapshot};

/// The only path served.
const CHAT_PATH: &str = "/v1/chat/completions";

/// The most bytes of a held request, as for `ai_token_limit`.
const MAX_PROMPT_BYTES: u64 = 64 * 1024;

/// The most bytes the chunk hook collects before it gives up: a held body plus the edits of the
/// stages before it.
const MAX_REQUEST_BYTES: usize = 128 * 1024;

/// The longest model name, and the most names in `allowed_models`.
const MAX_MODEL: usize = 256;
const MAX_ALLOWED: usize = 64;

/// The providers, each reached through its OpenAI-compatible chat completions endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum Provider {
    /// `api.openai.com`.
    Openai,
    /// An Azure OpenAI deployment: the path names the deployment and the API version, the key
    /// goes in `api-key`.
    AzureOpenai,
    /// `api.anthropic.com`, through its OpenAI SDK compatibility layer.
    Anthropic,
    /// Google's Gemini OpenAI-compatible endpoint.
    Gemini,
    /// `api.mistral.ai`.
    Mistral,
    /// Amazon Bedrock, the `bedrock-runtime` OpenAI-compatible endpoint, with a Bedrock API key.
    Bedrock,
    /// An Ollama server: no key.
    Ollama,
    /// Any server that speaks the OpenAI path. A key is optional.
    OpenaiCompatible,
}

impl Provider {
    /// The `gen_ai.system` of a span.
    fn system(self) -> &'static str {
        match self {
            Self::Openai => "openai",
            Self::AzureOpenai => "az.ai.openai",
            Self::Anthropic => "anthropic",
            Self::Gemini => "gemini",
            Self::Mistral => "mistral",
            Self::Bedrock => "aws.bedrock",
            Self::Ollama => "ollama",
            Self::OpenaiCompatible => "openai_compatible",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Openai => "openai",
            Self::AzureOpenai => "azure_openai",
            Self::Anthropic => "anthropic",
            Self::Gemini => "gemini",
            Self::Mistral => "mistral",
            Self::Bedrock => "bedrock",
            Self::Ollama => "ollama",
            Self::OpenaiCompatible => "openai_compatible",
        }
    }

    /// Whether a key is required.
    fn needs_credential(self) -> bool {
        !matches!(self, Self::Ollama | Self::OpenaiCompatible)
    }

    /// Whether the provider takes a key at all.
    fn takes_credential(self) -> bool {
        self != Self::Ollama
    }
}

/// The `azure` block.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Azure {
    /// The deployment name, in the path.
    deployment: String,
    /// The `api-version` query parameter, like `2024-10-21`.
    api_version: String,
}

/// The configuration of an `ai_gateway` middleware.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The provider the router speaks to.
    provider: Provider,
    /// A name of `AI_CREDENTIALS_FILE` that lists this app's tenant. Required for every provider
    /// but `ollama`, which takes none.
    #[serde(default)]
    credential: Option<String>,
    /// The model every request asks for, unless the client may choose.
    #[serde(default)]
    model: Option<String>,
    /// Lets the client name the model, within `allowed_models`. Default `false`.
    #[serde(default)]
    allow_model_override: bool,
    /// The models a client may name. Empty allows any. Needs `allow_model_override`.
    #[serde(default)]
    allowed_models: Vec<String>,
    /// The deployment and API version. Required for `azure_openai`, refused otherwise.
    #[serde(default)]
    azure: Option<Azure>,
}

fn invalid(message: impl std::fmt::Display) -> Invalid {
    Invalid::new("invalid_middleware", format!("ai_gateway: {message}"))
}

/// A header the provider wants the key in, and its value.
#[derive(Debug)]
struct Auth {
    name: HeaderName,
    value: HeaderValue,
}

#[derive(Debug)]
struct Parts {
    provider: Provider,
    credential: Option<Box<str>>,
    model: Option<Box<str>>,
    allow_override: bool,
    allowed: Box<[Box<str>]>,
    azure: Option<Azure>,
    /// The path and query the provider is asked for.
    target: Uri,
    /// The key in its header, set by [`bind`]. `None` for a provider that takes none.
    auth: Option<Auth>,
}

/// A compiled `ai_gateway` middleware.
#[derive(Debug)]
pub struct AiGateway(Box<Parts>);

/// What a request keeps of its `ai_gateway` stage.
#[derive(Debug, Default)]
pub struct State(Option<Box<Active>>);

#[derive(Debug, Default)]
struct Active {
    /// The model the provider is asked for.
    model: Box<str>,
    /// How many bytes the `model` edit adds to the body (negative: removes).
    delta: i64,
    /// The held prompt, charged until the request ends.
    _charge: Option<BufferGuard>,
    /// A body arriving in pieces, collected until its end.
    pending: Vec<u8>,
}

/// `model` as a JSON string.
fn json_string(model: &str) -> Vec<u8> {
    serde_json::to_vec(model).unwrap_or_default()
}

/// `body` with its top-level `model` set to `model`: the value replaced where the key is, or the
/// key added after the opening brace. `None` when `body` is not one JSON object.
fn set_model(body: &[u8], model: &str) -> Option<Bytes> {
    let all = entries(body)?;
    let value = json_string(model);
    let mut found = all.iter().filter(|entry| entry.key == "model");
    let first = found.next();
    if found.next().is_some() {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() + value.len() + 10);
    match first {
        Some(entry) => {
            out.extend_from_slice(body.get(..entry.value.start)?);
            out.extend_from_slice(&value);
            out.extend_from_slice(body.get(entry.value.end..)?);
        }
        None => {
            let open = body.iter().position(|byte| *byte == b'{')?;
            out.extend_from_slice(body.get(..=open)?);
            out.extend_from_slice(b"\"model\":");
            out.extend_from_slice(&value);
            if !all.is_empty() {
                out.push(b',');
            }
            out.extend_from_slice(body.get(open + 1..)?);
        }
    }
    Some(Bytes::from(out))
}

/// The client's `model`: `Ok(None)` when it names none or not a string, `Err` for a key that
/// appears twice.
fn client_model(body: &[u8], all: &[Entry]) -> Result<Option<String>, ()> {
    let mut found = all.iter().filter(|entry| entry.key == "model");
    let first = found.next();
    if found.next().is_some() {
        return Err(());
    }
    Ok(first
        .and_then(|entry| serde_json::from_slice::<String>(body.get(entry.value.clone())?).ok()))
}

fn valid_model(model: &str) -> bool {
    !model.is_empty() && model.len() <= MAX_MODEL && !model.chars().any(char::is_control)
}

fn valid_azure(azure: &Azure) -> bool {
    let word = |text: &str, max: usize| {
        !text.is_empty()
            && text.len() <= max
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    word(&azure.deployment, 64) && word(&azure.api_version, 32)
}

/// The path (and query) the provider is asked for.
fn target_of(provider: Provider, azure: Option<&Azure>) -> Option<Uri> {
    let text = match (provider, azure) {
        (Provider::AzureOpenai, Some(azure)) => format!(
            "/openai/deployments/{}/chat/completions?api-version={}",
            azure.deployment, azure.api_version
        ),
        (Provider::Gemini, _) => "/v1beta/openai/chat/completions".to_owned(),
        (Provider::Bedrock, _) => "/openai/v1/chat/completions".to_owned(),
        (_, _) => "/v1/chat/completions".to_owned(),
    };
    text.parse().ok()
}

impl AiGateway {
    /// Resolves the credential the stage names against the operator's, and builds the header the
    /// provider gets it in.
    fn bind(&mut self, app: &App, credentials: &Credentials) -> Result<(), Invalid> {
        let parts = &mut *self.0;
        let Some(name) = parts.credential.as_deref() else {
            return Ok(());
        };
        let entry = credentials.get(name).ok_or_else(|| {
            Invalid::new(
                "unknown_ai_credential",
                format!("ai_gateway: credential {name:?} is not declared"),
            )
            .with("credential", name)
        })?;
        if !entry.allows(&app.tenant) {
            return Err(Invalid::new(
                "ai_credential_forbidden",
                format!(
                    "ai_gateway: credential {name:?} is not available to tenant {}",
                    app.tenant
                ),
            )
            .with("credential", name)
            .with("tenant", &*app.tenant));
        }
        let key = entry.key().expose();
        let (header, text) = if parts.provider == Provider::AzureOpenai {
            (HeaderName::from_static("api-key"), key.to_owned())
        } else {
            (AUTHORIZATION, format!("Bearer {key}"))
        };
        let mut value = HeaderValue::from_str(&text)
            .map_err(|_| invalid("the credential's key cannot travel in a header"))?;
        value.set_sensitive(true);
        parts.auth = Some(Auth {
            name: header,
            value,
        });
        Ok(())
    }

    /// Decides the model of a held body. The inner `Err` is the refusal to write.
    fn effective_model(&self, body: &[u8]) -> Result<Box<str>, AppError> {
        let parts = &*self.0;
        let Some(all) = entries(body) else {
            return Err(AppError::BadRequest("bad request".into()));
        };
        let Ok(asked) = client_model(body, &all) else {
            return Err(AppError::BadRequest("bad request".into()));
        };
        if parts.allow_override
            && let Some(asked) = asked
        {
            let allowed = parts.allowed.is_empty() || parts.allowed.iter().any(|m| **m == *asked);
            return if allowed && valid_model(&asked) {
                Ok(asked.into())
            } else {
                Err(AppError::AiModelRefused)
            };
        }
        parts.model.clone().ok_or(AppError::AiModelRefused)
    }

    async fn hold(
        &self,
        cx: &mut RequestCx<'_>,
        state: &mut State,
    ) -> pingora::Result<Result<(), AppError>> {
        let declared = declared_length(&cx.session.req_header().headers);
        if declared.is_some_and(|declared| declared > MAX_PROMPT_BYTES) {
            return Ok(Err(if expects_continue(cx.session.req_header()) {
                AppError::ExpectationFailed
            } else {
                AppError::PayloadTooLarge
            }));
        }
        let Some(tenant) = cx.tenant else {
            *cx.capacity_refusal = true;
            return Ok(Err(AppError::BufferingOverBudget));
        };
        let Some(charge) = tenant.reserve_buffering(declared.unwrap_or(MAX_PROMPT_BYTES)) else {
            *cx.capacity_refusal = true;
            return Ok(Err(AppError::BufferingOverBudget));
        };
        let body = match buffering::hold_body(cx.session, cx.body_held, MAX_PROMPT_BYTES).await? {
            Ok(body) => body,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let model = match self.effective_model(&body) {
            Ok(model) => model,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let delta = set_model(&body, &model).map_or(0, |edited| {
            i64::try_from(edited.len()).unwrap_or(0) - i64::try_from(body.len()).unwrap_or(0)
        });
        *cx.gen_ai = Some(GenAi {
            system: self.0.provider.system(),
            request_model: model.clone(),
            response_model: None,
            input_tokens: None,
            output_tokens: None,
        });
        state.0 = Some(Box::new(Active {
            model,
            delta,
            _charge: Some(charge),
            pending: Vec::new(),
        }));
        Ok(Ok(()))
    }
}

impl Kind for AiGateway {
    type State = State;

    fn compile(declared: &Declared, _cx: &mut CompileCx<'_>) -> Result<Self, Invalid> {
        let config: Config =
            serde_json::from_value(Value::Object(declared.config.clone())).map_err(invalid)?;
        let provider = config.provider;
        match (&config.azure, provider) {
            (None, Provider::AzureOpenai) => {
                return Err(invalid(
                    "`azure` (`deployment` and `api_version`) is required for azure_openai",
                ));
            }
            (Some(_), other) if other != Provider::AzureOpenai => {
                return Err(invalid("`azure` is only for azure_openai"));
            }
            (Some(azure), _) if !valid_azure(azure) => {
                return Err(invalid(
                    "`azure.deployment` (at most 64) and `azure.api_version` (at most 32) are letters, digits, `.`, `_` and `-`",
                ));
            }
            _ => {}
        }
        match config.credential.as_deref() {
            Some("") => {
                return Err(invalid(
                    "`credential` names an entry of the operator's file",
                ));
            }
            None if provider.needs_credential() => {
                return Err(invalid(format!(
                    "`credential` is required for {}",
                    provider.name()
                )));
            }
            Some(_) if !provider.takes_credential() => {
                return Err(invalid("ollama takes no `credential`"));
            }
            _ => {}
        }
        if let Some(model) = &config.model
            && !valid_model(model)
        {
            return Err(invalid(format!(
                "`model` is 1 to {MAX_MODEL} bytes, no control character"
            )));
        }
        if config.allowed_models.len() > MAX_ALLOWED
            || config
                .allowed_models
                .iter()
                .any(|model| !valid_model(model))
        {
            return Err(invalid(format!(
                "`allowed_models` lists at most {MAX_ALLOWED} names of 1 to {MAX_MODEL} bytes"
            )));
        }
        if !config.allowed_models.is_empty() && !config.allow_model_override {
            return Err(invalid("`allowed_models` needs `allow_model_override`"));
        }
        if config.model.is_none() && !config.allow_model_override {
            return Err(invalid(
                "needs `model`, or `allow_model_override` so the client names one",
            ));
        }
        let target = target_of(provider, config.azure.as_ref())
            .ok_or_else(|| invalid("the provider's path cannot be built"))?;
        Ok(Self(Box::new(Parts {
            provider,
            credential: config.credential.map(Into::into),
            model: config.model.map(Into::into),
            allow_override: config.allow_model_override,
            allowed: config.allowed_models.into_iter().map(Into::into).collect(),
            azure: config.azure,
            target,
            auth: None,
        })))
    }

    async fn request(&self, cx: &mut RequestCx<'_>, state: &mut State) -> pingora::Result<Flow> {
        let request = cx.session.req_header();
        let served = request.method == Method::POST && request.uri.path() == CHAT_PATH;
        let refusal = if served {
            match self.hold(cx, state).await? {
                Ok(()) => return Ok(Flow::Continue),
                Err(refusal) => refusal,
            }
        } else {
            AppError::NotFound
        };
        *cx.capacity_refusal = refusal.is_capacity_refusal();
        *cx.reason = Some(refusal.log_reason());
        respond::write_error(cx.session, &refusal).await?;
        Ok(Flow::Respond)
    }

    /// The provider's path, the operator's key and nothing of the client's.
    fn upstream_request(
        &self,
        request: &mut RequestHeader,
        state: &mut State,
    ) -> pingora::Result<()> {
        let Some(active) = state.0.as_deref() else {
            return Ok(());
        };
        let parts = &*self.0;
        for name in ["authorization", "api-key", "x-api-key"] {
            request.remove_header(name);
        }
        if let Some(auth) = &parts.auth {
            request.insert_header(auth.name.clone(), auth.value.clone())?;
        }
        request.set_uri(parts.target.clone());
        request.insert_header(ACCEPT_ENCODING, "identity")?;
        // An earlier stage may have changed the length already: this edit adds its own bytes.
        if let Some(length) = request
            .headers
            .get(CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|text| text.trim().parse::<i64>().ok())
        {
            let edited = length.saturating_add(active.delta).max(0);
            request.insert_header(CONTENT_LENGTH, edited.to_string())?;
        }
        Ok(())
    }

    /// Replaces the `model` of the body the stage got: the held body is replayed as one chunk
    /// (on a retry too), so this edits the bytes an earlier stage left.
    fn request_body_chunk(
        &self,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        state: &mut State,
    ) -> Result<(), AppError> {
        let Some(active) = state.0.as_deref_mut() else {
            return Ok(());
        };
        if let Some(chunk) = body.take() {
            if active.pending.len().saturating_add(chunk.len()) > MAX_REQUEST_BYTES {
                return Err(AppError::PayloadTooLarge);
            }
            active.pending.extend_from_slice(&chunk);
        }
        if !end_of_stream {
            // A chunk with nothing left is `Some` of no bytes, never `None`.
            *body = Some(Bytes::new());
            return Ok(());
        }
        let whole = std::mem::take(&mut active.pending);
        *body = Some(set_model(&whole, &active.model).unwrap_or_else(|| Bytes::from(whole)));
        Ok(())
    }

    /// The operator's key is an identity the stage put in: a mirror gets it only with
    /// `forward_credentials`.
    fn carries_identity(&self, name: &http::HeaderName) -> bool {
        self.0.auth.as_ref().is_some_and(|auth| auth.name == *name)
    }

    /// Dropping the stage unpins the model; letting the client choose, or choose more, hands
    /// the model to the client.
    fn posture(&self, new: Option<&Self>) -> Vec<&'static str> {
        let Some(new) = new else {
            return vec![kind::REMOVED];
        };
        let (old, now) = (&*self.0, &*new.0);
        let mut kinds = Vec::new();
        if now.allow_override && !old.allow_override {
            kinds.push(kind::OVERRIDE_ENABLED);
        }
        let widened = now.allow_override
            && old.allow_override
            && (now.allowed.is_empty() && !old.allowed.is_empty()
                || !now.allowed.is_empty()
                    && now.allowed.iter().any(|model| !old.allowed.contains(model))
                    && !old.allowed.is_empty());
        if widened {
            kinds.push(kind::MODELS_WIDENED);
        }
        kinds
    }

    fn describe(&self) -> Value {
        let parts = &*self.0;
        json!({
            "provider": parts.provider.name(),
            "credential": parts.credential,
            "model": parts.model,
            "allow_model_override": parts.allow_override,
            "allowed_models": parts.allowed,
            "azure": parts.azure.as_ref().map(|azure| json!({
                "deployment": azure.deployment,
                "api_version": azure.api_version,
            })),
        })
    }
}

/// What changed for the worse.
pub mod kind {
    /// The stage is gone: the model is no longer pinned and the key no longer injected.
    pub const REMOVED: &str = "ai_gateway_removed";
    /// A client may now choose the model.
    pub const OVERRIDE_ENABLED: &str = "ai_gateway_model_override_enabled";
    /// The models a client may choose grew.
    pub const MODELS_WIDENED: &str = "ai_gateway_models_widened";
}

/// Binds every `ai_gateway` middleware of the snapshot (`stages` are the compiled stages of each
/// app, in the snapshot's order): the credential it names must exist and list the app's tenant.
pub(crate) fn bind<'a>(
    snapshot: &Snapshot,
    credentials: &Credentials,
    stages: impl Iterator<Item = &'a mut [Named]>,
) -> Vec<Rejected> {
    let mut rejected = Vec::new();
    for (app, stages) in snapshot.apps.iter().zip(stages) {
        for named in stages {
            if let Stage::AiGateway(gateway) = &mut named.stage
                && let Err(invalid) = gateway.bind(app, credentials)
            {
                rejected.push(Rejected::new(
                    app,
                    format!("middleware {}", named.name),
                    invalid,
                ));
            }
        }
    }
    rejected
}

/// Refuses a chain that has an `ai_gateway` before an `ai_token_limit`, or two gateways: the
/// chunk hooks run in chain order, and the token limit would put its own copy of the body over
/// the gateway's edit.
///
/// # Errors
///
/// `invalid_middleware` naming both stages.
pub(crate) fn check_chain(stages: &[Named], chain: &[usize]) -> Result<(), Invalid> {
    let mut gateway: Option<&str> = None;
    for index in chain {
        let Some(named) = stages.get(*index) else {
            continue;
        };
        match &named.stage {
            Stage::AiGateway(_) => {
                if let Some(first) = gateway {
                    return Err(invalid(format!(
                        "middlewares {first} and {} are both in one chain: one chain speaks to one provider",
                        named.name
                    )));
                }
                gateway = Some(&named.name);
            }
            Stage::AiTokenLimit(_) => {
                if let Some(first) = gateway {
                    return Err(invalid(format!(
                        "middleware {first} comes before the ai_token_limit {} in one chain: put {} first, so the gateway edits the body the token limit rewrote",
                        named.name, named.name
                    )));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::wasm as engine;
    use serde_json::json;

    fn app() -> App {
        serde_json::from_value(json!({
            "id": "a", "tenant": "t1", "declared_by": "test", "tls": {"mode": "acme"},
            "routers": [], "revisions": [],
        }))
        .expect("app")
    }

    fn compile(config: &Value) -> Result<AiGateway, Invalid> {
        let mut declared = json!({"name": "llm", "type": "ai_gateway"});
        if let (Some(object), Some(extra)) = (declared.as_object_mut(), config.as_object()) {
            object.extend(extra.clone());
        }
        let declared: Declared = serde_json::from_value(declared).expect("declared");
        let app = app();
        let mut compiler = engine::Compiler::default();
        AiGateway::compile(
            &declared,
            &mut CompileCx {
                app: &app,
                engine: &mut compiler,
                portal: None,
            },
        )
    }

    fn openai() -> Value {
        json!({"provider": "openai", "credential": "prod", "model": "gpt-4o"})
    }

    #[test]
    fn ai_gateway_invalid_config_rejected() {
        assert!(compile(&openai()).is_ok());
        let with = |extra: Value| {
            let mut config = openai();
            if let (Some(config), Some(extra)) = (config.as_object_mut(), extra.as_object()) {
                config.extend(extra.clone());
            }
            config
        };
        for config in [
            json!({"provider": "openai", "model": "m"}),
            json!({"provider": "openai", "credential": "", "model": "m"}),
            json!({"provider": "nobody", "credential": "c", "model": "m"}),
            json!({"provider": "openai", "credential": "c"}),
            json!({"provider": "ollama", "credential": "c", "model": "m"}),
            json!({"provider": "azure_openai", "credential": "c", "model": "m"}),
            with(json!({"azure": {"deployment": "d", "api_version": "v"}})),
            json!({"provider": "azure_openai", "credential": "c", "model": "m",
                   "azure": {"deployment": "bad name", "api_version": "2024-10-21"}}),
            with(json!({"allowed_models": ["gpt-4o"]})),
            with(json!({"model": ""})),
            with(json!({"allow_model_override": true, "allowed_models": [""]})),
            with(json!({"allow_model_override": true, "allowed_models": vec!["m"; 65]})),
            with(json!({"surprise": 1})),
        ] {
            assert!(compile(&config).is_err(), "{config}");
        }
        assert!(compile(&json!({"provider": "ollama", "model": "llama3"})).is_ok());
        assert!(
            compile(&json!({"provider": "openai_compatible", "model": "m"})).is_ok(),
            "a key is optional there"
        );
        assert!(
            compile(
                &json!({"provider": "openai", "credential": "c", "allow_model_override": true})
            )
            .is_ok(),
            "the client names the model"
        );
    }

    #[test]
    fn ai_gateway_paths_follow_each_provider() {
        let target = |config: Value| compile(&config).expect("compiled").0.target.to_string();
        assert_eq!(target(openai()), "/v1/chat/completions");
        assert_eq!(
            target(json!({"provider": "anthropic", "credential": "c", "model": "m"})),
            "/v1/chat/completions"
        );
        assert_eq!(
            target(json!({"provider": "gemini", "credential": "c", "model": "m"})),
            "/v1beta/openai/chat/completions"
        );
        assert_eq!(
            target(json!({"provider": "bedrock", "credential": "c", "model": "m"})),
            "/openai/v1/chat/completions"
        );
        assert_eq!(
            target(
                json!({"provider": "azure_openai", "credential": "c", "model": "m",
                          "azure": {"deployment": "gpt4", "api_version": "2024-10-21"}})
            ),
            "/openai/deployments/gpt4/chat/completions?api-version=2024-10-21"
        );
    }

    #[test]
    fn ai_gateway_sets_the_model_and_keeps_every_other_byte() {
        let body = b"{ \"model\" : \"client-model\",\n \"messages\":[{\"role\":\"user\",\"content\":\"model\"}], \"temperature\": 1.0e0 }";
        let out = set_model(body, "pinned").expect("edited");
        assert_eq!(
            &*out,
            b"{ \"model\" : \"pinned\",\n \"messages\":[{\"role\":\"user\",\"content\":\"model\"}], \"temperature\": 1.0e0 }".as_slice()
        );
        assert_eq!(
            &*set_model(br#"{"messages":[]}"#, "m").expect("added"),
            br#"{"model":"m","messages":[]}"#.as_slice()
        );
        assert_eq!(
            &*set_model(b"{}", "m").expect("added to an empty object"),
            br#"{"model":"m"}"#.as_slice()
        );
        assert_eq!(
            &*set_model(br#"{"model":null,"n":1}"#, "m").expect("a null is replaced"),
            br#"{"model":"m","n":1}"#.as_slice()
        );
        assert_eq!(
            &*set_model(br#"{"x":{"model":"inner"},"model":"outer"}"#, "m").expect("top level"),
            br#"{"x":{"model":"inner"},"model":"m"}"#.as_slice()
        );
        let quoting = set_model(br#"{"model":"a"}"#, "we\"ird\\name").expect("escaped");
        let parsed: Value = serde_json::from_slice(&quoting).expect("valid JSON");
        assert_eq!(parsed["model"], "we\"ird\\name");
        for bad in [
            &br#"{"model":"a","model":"b"}"#[..],
            b"[]",
            b"",
            b"{\"model\":",
        ] {
            assert!(set_model(bad, "m").is_none(), "{bad:?}");
        }
    }

    #[allow(clippy::needless_pass_by_value)]
    fn gateway(extra: Value) -> AiGateway {
        let mut config = openai();
        if let (Some(config), Some(extra)) = (config.as_object_mut(), extra.as_object()) {
            config.extend(extra.clone());
        }
        compile(&config).expect("compiled")
    }

    fn model_of(gateway: &AiGateway, body: &str) -> Result<String, String> {
        gateway
            .effective_model(body.as_bytes())
            .map(|model| model.to_string())
            .map_err(|err| format!("{} {}", err.status().as_u16(), err.body()))
    }

    #[test]
    fn ai_gateway_pins_the_model_unless_the_client_may_choose() {
        let pinned = gateway(json!({}));
        assert_eq!(
            model_of(&pinned, r#"{"model":"gpt-5"}"#),
            Ok("gpt-4o".into())
        );
        assert_eq!(model_of(&pinned, r#"{"messages":[]}"#), Ok("gpt-4o".into()));
        assert_eq!(model_of(&pinned, r#"{"model":5}"#), Ok("gpt-4o".into()));

        let open = gateway(json!({"allow_model_override": true}));
        assert_eq!(model_of(&open, r#"{"model":"gpt-5"}"#), Ok("gpt-5".into()));
        assert_eq!(model_of(&open, r#"{"messages":[]}"#), Ok("gpt-4o".into()));

        let listed = gateway(
            json!({"allow_model_override": true, "allowed_models": ["gpt-4o", "gpt-4o-mini"]}),
        );
        assert_eq!(
            model_of(&listed, r#"{"model":"gpt-4o-mini"}"#),
            Ok("gpt-4o-mini".into())
        );
        let refused = model_of(&listed, r#"{"model":"o3"}"#).expect_err("refused");
        assert!(
            refused.starts_with("400 ") && refused.contains("model not allowed"),
            "{refused}"
        );

        let none = compile(
            &json!({"provider": "openai", "credential": "c", "allow_model_override": true}),
        )
        .expect("compiled");
        let missing = model_of(&none, r#"{"messages":[]}"#).expect_err("no model at all");
        assert!(missing.contains("model not allowed"), "{missing}");
    }

    #[test]
    fn ai_gateway_a_repeated_or_malformed_body_is_a_bad_request() {
        let gateway = gateway(json!({}));
        for body in [
            r#"{"model":"a","model":"b"}"#,
            r#"[{"model":"a"}]"#,
            r#"{"model":"a""#,
            "",
        ] {
            let err = model_of(&gateway, body).expect_err("refused");
            assert_eq!(err, r#"400 {"error":"bad request"}"#, "{body}");
        }
    }

    #[test]
    fn ai_gateway_posture_names_what_hands_the_model_to_the_client() {
        let pinned = gateway(json!({}));
        assert_eq!(pinned.posture(None), [kind::REMOVED]);
        assert!(pinned.posture(Some(&gateway(json!({})))).is_empty());
        let open = gateway(json!({"allow_model_override": true}));
        assert_eq!(pinned.posture(Some(&open)), [kind::OVERRIDE_ENABLED]);
        assert!(open.posture(Some(&pinned)).is_empty());
        let narrow = gateway(json!({"allow_model_override": true, "allowed_models": ["a"]}));
        let wide = gateway(json!({"allow_model_override": true, "allowed_models": ["a", "b"]}));
        let any = gateway(json!({"allow_model_override": true}));
        assert_eq!(narrow.posture(Some(&wide)), [kind::MODELS_WIDENED]);
        assert_eq!(narrow.posture(Some(&any)), [kind::MODELS_WIDENED]);
        assert!(wide.posture(Some(&narrow)).is_empty());
    }

    #[test]
    fn ai_gateway_describe_shows_no_key() {
        let mut bound = gateway(json!({}));
        let mut value = HeaderValue::from_static("Bearer sk-planted-key-7c1e");
        value.set_sensitive(true);
        bound.0.auth = Some(Auth {
            name: AUTHORIZATION,
            value,
        });
        let shown = bound.describe().to_string();
        assert!(
            shown.contains("gpt-4o") && shown.contains("prod"),
            "{shown}"
        );
        assert!(
            !shown.contains("sk-planted-key-7c1e") && !shown.contains("Bearer"),
            "describe shows the bound key: {shown}"
        );
    }
}
