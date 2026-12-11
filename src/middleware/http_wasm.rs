//! The `http_wasm` middleware: a Traefik WASM plugin, a module that speaks the
//! [http-wasm HTTP handler ABI](https://http-wasm.io/http-handler-abi/), run on the request and
//! on the response head. The host (the ABI, the limits, what a run may do) is in
//! [`crate::wasm::http_handler`]; the operator's modules are in [`plugins`]; this file is the
//! middleware kind around them. Full reference: `docs/ref/mw-http-wasm.md`.
//!
//! ```json
//! { "name": "demo", "type": "http_wasm", "plugin": "demo", "config": { "headers": { "X-Demo": "test" } } }
//! ```
//!
//! - **The plugin.** `plugin` names an entry of the operator's `HTTP_WASM_PLUGINS_FILE`, which
//!   lists the tenants that may use it, and the fuel and memory a request may spend in it. The
//!   module never comes from a snapshot.
//! - **The config.** `config`, at most 16 KiB of JSON, is what the guest's `get_config` returns.
//!   It may hold a secret of the tenant's, so no `describe`, `Debug` or log line shows it.
//! - **A request.** The guest's `handle_request` runs on a fresh instance in the blocking pool.
//!   It may change the method, URI, headers and body of the request, or answer it itself.
//! - **The response.** A plugin that exports `handle_response` keeps its instance, and its memory
//!   charge, until the upstream's response head arrives, then `handle_response` may change the
//!   head. Nothing of the response body is buffered.

pub mod plugins;

use std::fmt;
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, TRANSFER_ENCODING};
use http::{HeaderMap, Uri};
use pingora::http::{RequestHeader, ResponseHeader};
use serde::Deserialize;
use serde_json::{Value, json};

use super::buffering::{self, declared_length, expects_continue};
use super::plugin::ResponsePhase;
use super::{CompileCx, FinishCx, Flow, Kind, Named, RequestCx, Stage, StageState};
use crate::budget::BufferGuard;
use crate::compile::{Invalid, Rejected};
use crate::error::AppError;
use crate::respond;
use crate::wasm::http_handler::{
    BodyIn, Call, Done, Edits, Live, MAX_READ_BODY, Outcome, Plugin, RequestView, ResponseEdits,
};
use crate::wasm::{Executor, HeaderOp, Held, RunSlot, write_local};
use podgate_model::{App, Declared, Snapshot};

pub use plugins::{LoadError, Plugins};

/// The most JSON a plugin's `config` may be.
const CONFIG_MAX: usize = 16 * 1024;

/// The longest plugin name.
const MAX_NAME: usize = 64;

/// The configuration of an `http_wasm` middleware.
#[derive(Clone, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The plugin, by the name the operator gave it in `HTTP_WASM_PLUGINS_FILE`.
    pub plugin: String,
    /// What the plugin's `get_config` returns, as JSON: at most 16 KiB.
    #[serde(default)]
    pub config: Option<Value>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("plugin", &self.plugin)
            .field("config", &self.config.as_ref().map(|_| "[hidden]"))
            .finish()
    }
}

fn invalid(why: impl fmt::Display) -> Invalid {
    Invalid::new("invalid_middleware", format!("http_wasm: {why}"))
}

/// The plugin a stage resolved to, once bound.
struct Bound {
    plugin: Arc<Plugin>,
    app: Arc<str>,
    tenant: Arc<str>,
}

struct Parts {
    name: Box<str>,
    config: Arc<[u8]>,
    bound: Option<Bound>,
    digest: u64,
}

/// A compiled `http_wasm` middleware.
pub struct HttpWasm(Box<Parts>);

impl fmt::Debug for HttpWasm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpWasm")
            .field("plugin", &self.0.name)
            .field("config_bytes", &self.0.config.len())
            .field("bound", &self.0.bound.is_some())
            .finish()
    }
}

/// What one request keeps of its stage.
#[derive(Default)]
pub struct State(Option<Box<Active>>);

impl fmt::Debug for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("State")
            .field("active", &self.0.is_some())
            .finish()
    }
}

struct Active {
    /// The body the guest wrote for the upstream, in place of the client's.
    body: Option<Bytes>,
    /// What the guest did to the response in `handle_request`.
    response: ResponseEdits,
    /// The instance that runs `handle_response`.
    live: Option<Live>,
    /// The memory the instance holds, charged to the tenant until the response head.
    memory: Option<Held>,
    /// The charge for the request body held for a guest that reads it.
    _charge: Option<BufferGuard>,
    /// For the `handle_response` of a request that never reaches the response head.
    executor: Executor,
    app: Arc<str>,
}

impl HttpWasm {
    /// Resolves the plugin the stage names against the operator's.
    fn bind(&mut self, app: &App, plugins: &Plugins) -> Result<(), Invalid> {
        let parts = &mut *self.0;
        let entry = plugins.get(&parts.name).ok_or_else(|| {
            Invalid::new(
                "unknown_http_wasm_plugin",
                format!("http_wasm: plugin {:?} is not declared", &*parts.name),
            )
            .with("plugin", &*parts.name)
        })?;
        if !entry.allows(&app.tenant) {
            return Err(Invalid::new(
                "http_wasm_plugin_forbidden",
                format!(
                    "http_wasm: plugin {:?} is not available to tenant {}",
                    &*parts.name, app.tenant
                ),
            )
            .with("plugin", &*parts.name)
            .with("tenant", &*app.tenant));
        }
        let plugin = Arc::clone(entry.plugin());
        let mut hasher = std::hash::DefaultHasher::new();
        plugin.digest().hash(&mut hasher);
        parts.config.hash(&mut hasher);
        parts.digest = hasher.finish();
        parts.bound = Some(Bound {
            plugin,
            app: Arc::from(&*app.id),
            tenant: Arc::from(&*app.tenant),
        });
        Ok(())
    }

    /// Reads the request body into the replay buffer for a guest that asked for it. The inner
    /// `Err` is the refusal to write.
    async fn hold(
        cx: &mut RequestCx<'_>,
    ) -> pingora::Result<Result<(Bytes, BufferGuard), AppError>> {
        let declared = declared_length(&cx.session.req_header().headers);
        if declared.is_some_and(|declared| declared > MAX_READ_BODY) {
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
        let Some(charge) = tenant.reserve_buffering(declared.unwrap_or(MAX_READ_BODY)) else {
            *cx.capacity_refusal = true;
            return Ok(Err(AppError::BufferingOverBudget));
        };
        match buffering::hold_body(cx.session, cx.body_held, MAX_READ_BODY).await? {
            Ok(body) => Ok(Ok((body, charge))),
            Err(refusal) => Ok(Err(refusal)),
        }
    }
}

/// What the guest may know of the request.
fn view_of(cx: &RequestCx<'_>, body: BodyIn) -> RequestView {
    let request = cx.session.req_header();
    let mut headers = request.headers.clone();
    if !headers.contains_key(http::header::HOST)
        && let Some(authority) = request.uri.authority()
        && let Ok(value) = http::HeaderValue::from_str(authority.as_str())
    {
        headers.insert(http::header::HOST, value);
    }
    let port = cx
        .session
        .client_addr()
        .and_then(|addr| addr.as_inet())
        .filter(|peer| peer.ip() == cx.forwarded.client_ip)
        .map_or(0, SocketAddr::port);
    RequestView {
        method: request.method.clone(),
        uri: request
            .uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str)
            .to_owned(),
        version: match request.version {
            http::Version::HTTP_09 => "HTTP/0.9",
            http::Version::HTTP_10 => "HTTP/1.0",
            http::Version::HTTP_2 => "HTTP/2.0",
            http::Version::HTTP_3 => "HTTP/3.0",
            _ => "HTTP/1.1",
        },
        headers,
        source: SocketAddr::new(cx.forwarded.client_ip, port).to_string(),
        body,
    }
}

/// Whether the guest may not change `name`: the framing is podgate's.
fn is_framing(name: &http::HeaderName) -> bool {
    name == CONTENT_LENGTH || name == TRANSFER_ENCODING
}

/// Applies the guest's request changes to the head: the method, the URI and the headers. The
/// body is applied by the body hooks.
fn apply_request(request: &mut RequestHeader, edits: Edits) -> pingora::Result<()> {
    if let Some(method) = edits.method {
        request.set_method(method);
    }
    if let Some(target) = edits.uri
        && let Ok(target) = target.parse::<http::uri::PathAndQuery>()
    {
        let mut parts = request.uri.clone().into_parts();
        parts.path_and_query = Some(target);
        if let Ok(uri) = Uri::from_parts(parts) {
            request.set_uri(uri);
        }
    }
    for op in edits.headers {
        match op {
            HeaderOp::Add(name, value) if !is_framing(&name) => {
                request.append_header(name, value)?;
            }
            HeaderOp::Replace(name, value) if !is_framing(&name) => {
                request.insert_header(name, value)?;
            }
            HeaderOp::Remove(name) if !is_framing(&name) => {
                request.remove_header(&name);
            }
            _ => {}
        }
    }
    Ok(())
}

/// Applies the guest's response changes to the upstream's head.
fn apply_response(response: &mut ResponseHeader, edits: ResponseEdits) -> pingora::Result<()> {
    for op in edits.headers {
        match op {
            HeaderOp::Add(name, value) if !is_framing(&name) => {
                response.append_header(name, value)?;
            }
            HeaderOp::Replace(name, value) if !is_framing(&name) => {
                response.insert_header(name, value)?;
            }
            HeaderOp::Remove(name) if !is_framing(&name) => {
                response.remove_header(&name);
            }
            _ => {}
        }
    }
    if let Some(status) = edits.status {
        response.set_status(status)?;
    }
    Ok(())
}

/// The refusal the client gets for a run that did not finish: `503` when no worker or memory
/// was free, else a plain `500` (the cause is logged, never sent).
async fn refuse(cx: &mut RequestCx<'_>, err: AppError) -> pingora::Result<Flow> {
    *cx.capacity_refusal = err.is_capacity_refusal();
    respond::write_error(cx.session, &err).await?;
    Ok(Flow::Respond)
}

fn failed(app: &str, cause: &str) -> AppError {
    tracing::warn!(app, %cause, "http_wasm plugin failed");
    AppError::Internal(anyhow::anyhow!("http_wasm plugin failed"))
}

/// Runs `handle_request` on the blocking pool; the slot comes back with the result, so the run's
/// memory stays charged for a second run.
async fn run(
    plugin: &Arc<Plugin>,
    call: &Call,
    view: RequestView,
    slot: RunSlot,
) -> (Result<Outcome, String>, Option<RunSlot>) {
    let plugin = Arc::clone(plugin);
    let call = call.clone();
    let joined = tokio::task::spawn_blocking(move || {
        let result = plugin.handle_request(call, view);
        (result, slot)
    })
    .await;
    match joined {
        Ok((result, slot)) => (result.map_err(|err| err.to_string()), Some(slot)),
        Err(err) => (Err(err.to_string()), None),
    }
}

impl Kind for HttpWasm {
    type State = State;

    fn compile(declared: &Declared, _cx: &mut CompileCx<'_>) -> Result<Self, Invalid> {
        let config: Config =
            serde_json::from_value(Value::Object(declared.config.clone())).map_err(invalid)?;
        let valid = !config.plugin.is_empty()
            && config.plugin.len() <= MAX_NAME
            && config
                .plugin
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'));
        if !valid {
            return Err(invalid(format!(
                "`plugin` {:?} is not the name of a plugin: 1 to {MAX_NAME} bytes of a-z, 0-9, `_` and `-`",
                config.plugin
            )));
        }
        let given = match &config.config {
            None | Some(Value::Null) => Vec::new(),
            Some(value) => serde_json::to_vec(value).map_err(invalid)?,
        };
        if given.len() > CONFIG_MAX {
            return Err(invalid(format!(
                "`config` is {} bytes of JSON, over the {CONFIG_MAX} a plugin is given",
                given.len()
            )));
        }
        Ok(Self(Box::new(Parts {
            name: config.plugin.into(),
            config: given.into(),
            bound: None,
            digest: 0,
        })))
    }

    async fn request(&self, cx: &mut RequestCx<'_>, state: &mut State) -> pingora::Result<Flow> {
        let Some(bound) = &self.0.bound else {
            return refuse(cx, failed("?", "the plugin was never bound")).await;
        };
        let slot = match cx
            .executor
            .admit(cx.tenant, bound.plugin.max_memory())
            .await
        {
            Ok(slot) => slot,
            Err(err) => {
                tracing::warn!(
                    app = &*bound.app,
                    "http_wasm refused: no worker or memory budget"
                );
                return refuse(cx, err).await;
            }
        };
        let call = Call {
            app: Arc::clone(&bound.app),
            tenant: Arc::clone(&bound.tenant),
            config: Arc::clone(&self.0.config),
        };
        let mut body = if cx.session.is_body_empty() {
            BodyIn::Absent
        } else {
            BodyIn::Unread
        };
        let mut charge = None;
        let mut slot = slot;
        let (done, memory) = loop {
            let (result, back) = run(&bound.plugin, &call, view_of(cx, body.clone()), slot).await;
            // The worker goes back to the pool at once. The memory stays charged only while an
            // instance is alive: for one that waits for the response head.
            let held = back.map(RunSlot::release_worker);
            match result {
                Ok(Outcome::Done(done)) => {
                    break (*done, held);
                }
                Ok(Outcome::NeedBody) => {
                    // No instance is left, so nothing is charged while the body is read.
                    drop(held);
                    match Self::hold(cx).await? {
                        Ok((bytes, guard)) => {
                            charge = Some(guard);
                            body = BodyIn::Held(bytes);
                        }
                        Err(refusal) => {
                            *cx.capacity_refusal = refusal.is_capacity_refusal();
                            *cx.reason = Some(refusal.log_reason());
                            respond::write_error(cx.session, &refusal).await?;
                            return Ok(Flow::Respond);
                        }
                    }
                    slot = match cx
                        .executor
                        .admit(cx.tenant, bound.plugin.max_memory())
                        .await
                    {
                        Ok(slot) => slot,
                        Err(err) => return refuse(cx, err).await,
                    };
                }
                Err(cause) => return refuse(cx, failed(&bound.app, &cause)).await,
            }
        };
        let Done {
            edits,
            answer,
            response,
            live,
            ..
        } = done;
        if let Some(answer) = answer {
            write_local(cx.session, answer).await?;
            return Ok(Flow::Respond);
        }
        let body = edits.body.clone();
        apply_request(cx.session.req_header_mut(), edits)?;
        // An instance that waits for the response head keeps its memory charge until then.
        let memory = live.is_some().then_some(memory).flatten();
        state.0 = Some(Box::new(Active {
            body,
            response,
            live,
            memory,
            _charge: charge,
            executor: cx.executor.clone(),
            app: Arc::clone(&bound.app),
        }));
        Ok(Flow::Continue)
    }

    /// The length of the body the guest wrote, and no `Transfer-Encoding`.
    fn upstream_request(
        &self,
        request: &mut RequestHeader,
        state: &mut State,
    ) -> pingora::Result<()> {
        if let Some(body) = state.0.as_deref().and_then(|active| active.body.as_ref()) {
            request.remove_header(&TRANSFER_ENCODING);
            request.insert_header(CONTENT_LENGTH, body.len().to_string())?;
        }
        Ok(())
    }

    /// Puts the body the guest wrote in place of the client's: the held body is replayed as one
    /// chunk (on a retry too), which this replaces whatever an earlier stage left.
    fn request_body_chunk(
        &self,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        state: &mut State,
    ) -> Result<(), AppError> {
        let Some(replacement) = state.0.as_deref().and_then(|active| active.body.as_ref()) else {
            return Ok(());
        };
        // A chunk with nothing left is `Some` of no bytes, never `None`.
        *body = Some(if end_of_stream {
            replacement.clone()
        } else {
            Bytes::new()
        });
        Ok(())
    }

    /// A request that ends without a response head the plugin could see (the upstream refused
    /// the connection or timed out, a later stage answered, an error page replaced the response)
    /// still gets its `handle_response`, with `is_error = 1`, as the ABI says. It runs after the
    /// client has been answered, on a task of its own; what it does to the response is dropped.
    fn finished(&self, cx: &FinishCx<'_>, state: &mut State) {
        let Some(active) = state.0.as_deref_mut() else {
            return;
        };
        let Some(live) = active.live.take() else {
            return;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let (memory, executor, app) = (
            active.memory.take(),
            active.executor.clone(),
            Arc::clone(&active.app),
        );
        let status = cx.status.unwrap_or(0);
        runtime.spawn(async move {
            // The instance's memory stays charged until the guest is done.
            let _memory = memory;
            let Ok(worker) = executor.admit(None, 0).await else {
                return;
            };
            let joined = tokio::task::spawn_blocking(move || {
                let _worker = worker;
                live.handle_response(status, HeaderMap::new(), true)
            })
            .await;
            match joined {
                Ok(Ok(_)) => {}
                Ok(Err(err)) => {
                    tracing::warn!(app = &*app, cause = %err, "http_wasm plugin failed in handle_response");
                }
                Err(err) => {
                    tracing::warn!(app = &*app, cause = %err, "http_wasm plugin failed in handle_response");
                }
            }
        });
    }

    /// A plugin that is gone is a check that is gone; one whose module, limits or config differ
    /// may check less than before, which a diff of compiled modules cannot tell.
    fn posture(&self, new: Option<&Self>) -> Vec<&'static str> {
        match new {
            None => vec![kind::REMOVED],
            Some(new) if new.0.digest != self.0.digest => vec![kind::CHANGED],
            Some(_) => Vec::new(),
        }
    }

    /// The plugin's name and the size of its config: never the config, which may hold a secret.
    fn describe(&self) -> Value {
        json!({ "plugin": &*self.0.name, "config_bytes": self.0.config.len() })
    }
}

/// The posture kinds of an `http_wasm` stage.
pub mod kind {
    /// The stage is gone.
    pub const REMOVED: &str = "http_wasm_removed";
    /// The module, its limits or its config changed.
    pub const CHANGED: &str = "http_wasm_changed";
}

impl HttpWasm {
    /// Runs `handle_response` on the instance the request kept, then applies what the guest did
    /// to the response head.
    async fn response_phase(
        &self,
        cx: &mut ResponsePhase<'_>,
        executor: &Executor,
        state: &mut State,
    ) -> Result<(), AppError> {
        let Some(active) = state.0.as_deref_mut() else {
            return Ok(());
        };
        let mut edits = std::mem::take(&mut active.response);
        if let Some(live) = active.live.take() {
            let worker = executor.admit(None, 0).await?;
            let status = cx.response.status.as_u16();
            let headers = cx.response.headers.clone();
            let joined = tokio::task::spawn_blocking(move || {
                let _worker = worker;
                live.handle_response(status, headers, false)
            })
            .await;
            // The instance is gone; so is its memory.
            active.memory = None;
            let app = self.0.bound.as_ref().map_or("?", |bound| &*bound.app);
            edits = match joined {
                Ok(Ok(edits)) => edits,
                Ok(Err(err)) => return Err(failed(app, &err.to_string())),
                Err(err) => return Err(failed(app, &err.to_string())),
            };
        }
        apply_response(cx.response, edits)
            .map_err(|err| AppError::Internal(anyhow::anyhow!("http_wasm response: {err}")))
    }
}

/// Binds every `http_wasm` middleware of the snapshot (`stages` are the compiled stages of each
/// app, in the snapshot's order): the plugin it names must exist and list the app's tenant.
pub(crate) fn bind<'a>(
    snapshot: &Snapshot,
    plugins: &Plugins,
    stages: impl Iterator<Item = &'a mut [Named]>,
) -> Vec<Rejected> {
    let mut rejected = Vec::new();
    for (app, stages) in snapshot.apps.iter().zip(stages) {
        for named in stages {
            if let Stage::HttpWasm(kind) = &mut named.stage
                && let Err(invalid) = kind.bind(app, plugins)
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

/// Runs the `handle_response` of the `http_wasm` stages of `chain`, last stage first.
///
/// # Errors
///
/// The [`AppError`] that replaces the response: a trap or no worker.
pub async fn run_response(
    stages: &[Named],
    chain: &[usize],
    cx: &mut ResponsePhase<'_>,
    executor: &Executor,
    state: &mut super::State,
) -> Result<(), AppError> {
    for (position, index) in chain.iter().enumerate().rev() {
        if let (
            Some(Named {
                stage: Stage::HttpWasm(kind),
                ..
            }),
            Some(StageState::HttpWasm(slot)),
        ) = (stages.get(*index), state.stages.get_mut(position))
        {
            kind.response_phase(cx, executor, slot).await?;
        }
    }
    Ok(())
}
