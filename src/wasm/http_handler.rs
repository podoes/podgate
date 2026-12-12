//! The http-wasm host: the engine behind the `http_wasm` middleware (`crate::middleware::http_wasm`),
//! which runs middleware written for Traefik's WASM plugin support. The ABI is the
//! [http-wasm HTTP handler ABI](https://http-wasm.io/http-handler-abi/); this file is its host.
//!
//! A plugin is a module that exports `memory`, `handle_request() -> i64` and, optionally,
//! `handle_response(req_ctx i32, is_error i32)`. The functions it may import are the ones in
//! `IMPORTS` from the module `http_handler`, and the harmless WASI stubs of
//! `super::wasi`. There are no sockets, no files and no callouts.
//!
//! # A run
//!
//! Every request gets a fresh `Store` and instance: nothing carries over between requests.
//! The store starts with the plugin's fuel and its linear memories are capped at its
//! `max_memory_bytes`. Fuel, memory and the worker pool bound the run exactly as they do for the
//! `wasm` kind (see `super`).
//!
//! 1. The instance is created and its `_initialize` or `_start` export runs when it has one
//!    (a Go or TinyGo module registers its handlers there; `proc_exit(0)` ends it normally).
//! 2. `handle_request` runs. Its result is `ctx << 32 | next`: with `next = 0` the response
//!    the guest wrote (`set_status_code`, response headers, `write_body`) answers the client and
//!    the request goes no further. With `next = 1` the request, with the changes the guest made
//!    to it, goes on.
//! 3. When `next = 1` and the module exports `handle_response`, the instance stays alive (a
//!    `Live`) until the upstream's response head arrives, and `handle_response(ctx, 0)` runs
//!    on it in the same store, so the fuel is one budget for the whole request. It may read and
//!    change the response head. A request that ends without one still gets `handle_response(ctx, 1)`,
//!    after the client has been answered, and what the guest does to the response is dropped.
//!
//! # What a host call does
//!
//! | Import | Behaviour |
//! |---|---|
//! | `enable_features` | returns `1`, `buffer_request`, the one feature podgate has: a request body is always readable. `buffer_response` and `trailers` are never granted |
//! | `get_config` | the middleware's `config` as JSON text |
//! | `log_enabled`, `log` | `tracing`, through the same budget as the `wasm` kind: 32 lines, 4 KiB |
//! | `get_method`, `set_method`, `get_uri`, `set_uri`, `get_protocol_version`, `get_source_addr` | the request; the URI is the path and query, `/` when empty |
//! | `get_header_names`, `get_header_values`, `set_header_value`, `add_header_value`, `remove_header` | request (`0`) and response (`1`) headers; trailers (`2`, `3`) read empty and trap on a write. At most 256 changes per run |
//! | `read_body` | the request body, up to 64 KiB; a response body reads as empty |
//! | `write_body` | request: replaces the body the upstream gets. Response, in `handle_request`: the body of the answer. Response, in `handle_response`: traps (nothing is buffered) |
//! | `get_status_code`, `set_status_code` | the response; in `handle_response` a changed status replaces the upstream's |
//!
//! A guest that reads a request body asks for something the run cannot give from inside: the
//! body arrives from the client asynchronously. The first run therefore stops at the first
//! `read_body` of a body that has not been read (`Outcome::NeedBody`), the middleware holds
//! the body, and the run starts again, from a fresh store, with the body. A run changes nothing
//! outside its store until it ends, so the aborted one leaves no trace.
//!
//! `Content-Length` and `Transfer-Encoding` the guest sets on the request or on the upstream's
//! response are not applied: the framing is podgate's. A local response always carries the
//! length of its body.

use std::hash::{Hash, Hasher};
use std::sync::Arc;

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, TRANSFER_ENCODING};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use wasmtime::{
    Caller, Engine, ExternType, FuncType, Instance, Linker, Memory, Module, Store, StoreLimits,
    StoreLimitsBuilder, ValType,
};

use super::{
    HeaderOp, LocalResponse, Logging, MAX_HEADER_OPS, MAX_TABLE_ELEMENTS, MAX_TABLES, Reason,
    call_optional, memory, region, wasi,
};

/// The module the host functions are imported from.
pub(crate) const MODULE: &str = "http_handler";

/// The host functions a plugin may import from [`MODULE`].
pub(crate) const IMPORTS: [&str; 19] = [
    "enable_features",
    "get_config",
    "log_enabled",
    "log",
    "get_method",
    "set_method",
    "get_uri",
    "set_uri",
    "get_protocol_version",
    "get_header_names",
    "get_header_values",
    "set_header_value",
    "add_header_value",
    "remove_header",
    "read_body",
    "write_body",
    "get_status_code",
    "set_status_code",
    "get_source_addr",
];

/// Whether a plugin may import `module.name`: the whole surface of [`link`].
fn is_allowed(module: &str, name: &str) -> bool {
    match module {
        MODULE => IMPORTS.contains(&name),
        wasi::MODULE => wasi::IMPORTS.contains(&name) || wasi::is_unavailable(name),
        _ => false,
    }
}

/// `feature_buffer_request`: the one feature of the ABI podgate supports.
const FEATURE_BUFFER_REQUEST: u32 = 1;

/// The most request body a guest reads, and the most body bytes it may write, request or
/// response.
pub(crate) const MAX_READ_BODY: u64 = 64 * 1024;
const MAX_WRITE_BODY: usize = 128 * 1024;

/// `header_kind`.
const KIND_REQUEST: u32 = 0;
const KIND_RESPONSE: u32 = 1;
const KIND_REQUEST_TRAILERS: u32 = 2;
const KIND_RESPONSE_TRAILERS: u32 = 3;

/// What the guest can read of the request body.
#[derive(Debug, Clone)]
pub(crate) enum BodyIn {
    /// The request has no body.
    Absent,
    /// The request has a body nobody has read: a guest that reads it ends the run with
    /// [`Outcome::NeedBody`].
    Unread,
    /// The whole body, held.
    Held(Bytes),
}

/// What a plugin may know of a request: owned, because the run is on another thread.
#[derive(Debug)]
pub(crate) struct RequestView {
    pub(crate) method: Method,
    /// The path and query, `/` when empty.
    pub(crate) uri: String,
    /// `HTTP/1.1`, `HTTP/2.0`.
    pub(crate) version: &'static str,
    pub(crate) headers: HeaderMap,
    /// `ip:port` of the client.
    pub(crate) source: String,
    pub(crate) body: BodyIn,
}

/// What a run needs to know of the stage and the app it belongs to.
#[derive(Debug, Clone)]
pub(crate) struct Call {
    pub(crate) app: Arc<str>,
    pub(crate) tenant: Arc<str>,
    /// The middleware's `config`, as the guest reads it.
    pub(crate) config: Arc<[u8]>,
}

/// What the guest did to the request.
#[derive(Debug, Default)]
pub(crate) struct Edits {
    pub(crate) method: Option<Method>,
    /// The new path and query.
    pub(crate) uri: Option<String>,
    pub(crate) headers: Vec<HeaderOp>,
    /// The body the upstream gets in place of the client's.
    pub(crate) body: Option<Bytes>,
}

/// What the guest did to the response, to apply when the response head arrives.
#[derive(Debug, Default)]
pub(crate) struct ResponseEdits {
    pub(crate) headers: Vec<HeaderOp>,
    /// A status the guest set in `handle_response`.
    pub(crate) status: Option<StatusCode>,
}

/// How a run of `handle_request` ended.
pub(crate) enum Outcome {
    /// The guest read a request body that has not been read yet; run again with it.
    NeedBody,
    Done(Box<Done>),
}

impl std::fmt::Debug for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NeedBody => f.write_str("NeedBody"),
            Self::Done(done) => f.debug_tuple("Done").field(&done.next).finish(),
        }
    }
}

/// A finished `handle_request`.
pub(crate) struct Done {
    /// Whether the request goes on (`next = 1`).
    pub(crate) next: bool,
    pub(crate) edits: Edits,
    /// The answer, when `next = 0`.
    pub(crate) answer: Option<LocalResponse>,
    /// The changes to the response a guest made in `handle_request`, for `next = 1`.
    pub(crate) response: ResponseEdits,
    /// The instance that runs `handle_response`, when there is one to run.
    pub(crate) live: Option<Live>,
}

/// An instance waiting for the upstream's response head.
pub(crate) struct Live {
    store: Store<Host>,
    instance: Instance,
    ctx: i32,
}

impl std::fmt::Debug for Live {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Live")
            .field("ctx", &self.ctx)
            .finish_non_exhaustive()
    }
}

impl Live {
    /// Runs `handle_response` on the response head (`status`, `headers`) in the same store;
    /// `is_error` says the request ended without a response head the guest could see (`status`
    /// is then the one the client got, or `0`). Blocking: call it off the reactor.
    ///
    /// # Errors
    ///
    /// A trap, running out of fuel, or a write the guest may not make.
    pub(crate) fn handle_response(
        mut self,
        status: u16,
        headers: HeaderMap,
        is_error: bool,
    ) -> wasmtime::Result<ResponseEdits> {
        let host = self.store.data_mut();
        host.phase = Phase::Response;
        host.status = status;
        host.status_set = false;
        host.response = headers;
        for op in &host.response_ops {
            replay(&mut host.response, op);
        }
        self.instance
            .get_typed_func::<(i32, i32), ()>(&mut self.store, "handle_response")?
            .call(&mut self.store, (self.ctx, i32::from(is_error)))?;
        let host = self.store.data_mut();
        Ok(ResponseEdits {
            headers: std::mem::take(&mut host.response_ops),
            status: host
                .status_set
                .then(|| StatusCode::from_u16(host.status).ok())
                .flatten(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Request,
    Response,
}

/// The `Store` data of one run.
struct Host {
    limits: StoreLimits,
    log: Logging,
    config: Arc<[u8]>,
    phase: Phase,
    method: Method,
    method_set: Option<Method>,
    uri: String,
    uri_set: Option<String>,
    version: &'static str,
    source: String,
    request: HeaderMap,
    request_ops: Vec<HeaderOp>,
    body: BodyIn,
    /// Bytes of the request body the guest has read.
    read: usize,
    body_out: Option<Vec<u8>>,
    response: HeaderMap,
    response_ops: Vec<HeaderOp>,
    status: u16,
    status_set: bool,
    response_body: Option<Vec<u8>>,
    ops_left: usize,
}

impl AsRef<Logging> for Host {
    fn as_ref(&self) -> &Logging {
        &self.log
    }
}

impl AsMut<Logging> for Host {
    fn as_mut(&mut self) -> &mut Logging {
        &mut self.log
    }
}

/// What a trap says when the guest read a request body that is not here yet.
#[derive(Debug)]
struct NeedBody;

impl std::fmt::Display for NeedBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the request body is not read yet")
    }
}

impl std::error::Error for NeedBody {}

fn replay(map: &mut HeaderMap, op: &HeaderOp) {
    match op {
        HeaderOp::Add(name, value) => {
            map.append(name.clone(), value.clone());
        }
        HeaderOp::Replace(name, value) => {
            map.insert(name.clone(), value.clone());
        }
        HeaderOp::Remove(name) => {
            map.remove(name);
        }
    }
}

enum Change {
    Set,
    Add,
    Remove,
}

impl Host {
    /// The header map of `kind`; `None` for the trailers a host without them reads as empty.
    fn map(&self, kind: u32) -> wasmtime::Result<Option<&HeaderMap>> {
        match kind {
            KIND_REQUEST => Ok(Some(&self.request)),
            KIND_RESPONSE => Ok(Some(&self.response)),
            KIND_REQUEST_TRAILERS | KIND_RESPONSE_TRAILERS => Ok(None),
            other => Err(wasmtime::format_err!("{other} is not a header kind")),
        }
    }

    fn change(
        &mut self,
        kind: u32,
        change: &Change,
        name: HeaderName,
        value: Option<HeaderValue>,
    ) -> wasmtime::Result<()> {
        let (map, ops) = match kind {
            KIND_REQUEST if self.phase == Phase::Request => {
                (&mut self.request, &mut self.request_ops)
            }
            KIND_REQUEST => {
                return Err(wasmtime::format_err!(
                    "the request has been sent: its headers can no longer change"
                ));
            }
            KIND_RESPONSE => (&mut self.response, &mut self.response_ops),
            KIND_REQUEST_TRAILERS | KIND_RESPONSE_TRAILERS => {
                return Err(wasmtime::format_err!(
                    "trailers are not supported: enable_features never grants them"
                ));
            }
            other => return Err(wasmtime::format_err!("{other} is not a header kind")),
        };
        if self.ops_left == 0 {
            return Err(wasmtime::format_err!(
                "more than {MAX_HEADER_OPS} header changes in one run"
            ));
        }
        self.ops_left -= 1;
        let op = match (change, value) {
            (Change::Set, Some(value)) => HeaderOp::Replace(name, value),
            (Change::Add, Some(value)) => HeaderOp::Add(name, value),
            (Change::Remove, _) => HeaderOp::Remove(name),
            (_, None) => return Err(wasmtime::format_err!("a header change has no value")),
        };
        replay(map, &op);
        ops.push(op);
        Ok(())
    }
}

/// A compiled plugin: the module, linked against the host functions, and its limits.
pub(crate) struct Plugin {
    pre: wasmtime::InstancePre<Host>,
    fuel: u64,
    max_memory: usize,
    has_response: bool,
    digest: u64,
}

impl std::fmt::Debug for Plugin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Plugin")
            .field("fuel", &self.fuel)
            .field("max_memory", &self.max_memory)
            .field("has_response", &self.has_response)
            .finish_non_exhaustive()
    }
}

impl Plugin {
    /// Linear memory a run may use, in bytes: what it charges to its tenant.
    pub(crate) fn max_memory(&self) -> u64 {
        u64::try_from(self.max_memory).unwrap_or(u64::MAX)
    }

    /// A hash of the module and its limits, for the posture diff of a plan.
    pub(crate) fn digest(&self) -> u64 {
        self.digest
    }

    /// Runs the guest's `handle_request` on `view` in a fresh store. Blocking: call it off the
    /// reactor.
    ///
    /// # Errors
    ///
    /// A trap, running out of fuel, exceeding the memory limit, or a call the guest may not make.
    pub(crate) fn handle_request(
        &self,
        call: Call,
        view: RequestView,
    ) -> wasmtime::Result<Outcome> {
        let host = Host {
            limits: StoreLimitsBuilder::new()
                .memory_size(self.max_memory)
                .memories(1)
                .tables(MAX_TABLES)
                .table_elements(MAX_TABLE_ELEMENTS)
                .instances(1)
                .trap_on_grow_failure(true)
                .build(),
            log: Logging::new(call.app, call.tenant),
            config: call.config,
            phase: Phase::Request,
            method: view.method,
            method_set: None,
            uri: view.uri,
            uri_set: None,
            version: view.version,
            source: view.source,
            request: view.headers,
            request_ops: Vec::new(),
            body: view.body,
            read: 0,
            body_out: None,
            response: HeaderMap::new(),
            response_ops: Vec::new(),
            status: 200,
            status_set: false,
            response_body: None,
            ops_left: MAX_HEADER_OPS,
        };
        let mut store = Store::new(self.pre.module().engine(), host);
        store.limiter(|host| &mut host.limits);
        store.set_fuel(self.fuel)?;
        let instance = self.pre.instantiate(&mut store)?;
        for start in ["_initialize", "_start"] {
            match call_optional::<Host, (), ()>(instance, &mut store, start, ()) {
                Ok(_) => {}
                // A command module ends its start function with `proc_exit(0)`.
                Err(err)
                    if err
                        .downcast_ref::<wasi::Exit>()
                        .is_some_and(|exit| exit.0 == 0) => {}
                Err(err) => return Err(err),
            }
        }
        let result = instance
            .get_typed_func::<(), i64>(&mut store, "handle_request")?
            .call(&mut store, ());
        let ctx_next = match result {
            Ok(value) => u64::from_ne_bytes(value.to_ne_bytes()),
            Err(err) if err.downcast_ref::<NeedBody>().is_some() => return Ok(Outcome::NeedBody),
            Err(err) => return Err(err),
        };
        let next = ctx_next & 1 == 1;
        let ctx = i32::from_ne_bytes(u32::try_from(ctx_next >> 32).unwrap_or(0).to_ne_bytes());
        let host = store.data_mut();
        let edits = Edits {
            method: host.method_set.take(),
            uri: host.uri_set.take(),
            headers: std::mem::take(&mut host.request_ops),
            body: host.body_out.take().map(Bytes::from),
        };
        let response_ops = std::mem::take(&mut host.response_ops);
        if !next {
            let status = StatusCode::from_u16(host.status)
                .map_err(|_| wasmtime::format_err!("{} is not a status code", host.status))?;
            let mut headers = Vec::with_capacity(host.response.len());
            for (name, value) in &host.response {
                if name != TRANSFER_ENCODING && name != CONTENT_LENGTH {
                    headers.push((name.clone(), value.clone()));
                }
            }
            let answer = LocalResponse {
                status,
                headers,
                body: host
                    .response_body
                    .take()
                    .map(Bytes::from)
                    .unwrap_or_default(),
            };
            return Ok(Outcome::Done(Box::new(Done {
                next,
                edits,
                answer: Some(answer),
                response: ResponseEdits::default(),
                live: None,
            })));
        }
        host.response_ops = response_ops.iter().map(clone_op).collect();
        let live = self.has_response.then_some(Live {
            store,
            instance,
            ctx,
        });
        Ok(Outcome::Done(Box::new(Done {
            next,
            edits,
            answer: None,
            response: ResponseEdits {
                headers: response_ops,
                status: None,
            },
            live,
        })))
    }
}

fn clone_op(op: &HeaderOp) -> HeaderOp {
    match op {
        HeaderOp::Add(name, value) => HeaderOp::Add(name.clone(), value.clone()),
        HeaderOp::Replace(name, value) => HeaderOp::Replace(name.clone(), value.clone()),
        HeaderOp::Remove(name) => HeaderOp::Remove(name.clone()),
    }
}

/// The engine and linker every plugin of the operator's file is compiled with.
pub(crate) struct Compiler {
    engine: Engine,
    linker: Linker<Host>,
}

impl std::fmt::Debug for Compiler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Compiler").finish_non_exhaustive()
    }
}

impl Compiler {
    /// Starts the engine.
    ///
    /// # Errors
    ///
    /// [`Reason::Engine`] when the engine cannot start.
    pub(crate) fn new() -> Result<Self, Reason> {
        let engine = super::engine().map_err(|err| Reason::Engine(err.to_string().into()))?;
        let linker = link(&engine).map_err(|err| Reason::Engine(err.to_string().into()))?;
        Ok(Self { engine, linker })
    }

    /// Compiles the module `wasm` with `fuel` instructions and `max_memory_bytes` of memory
    /// per run.
    ///
    /// # Errors
    ///
    /// The [`Reason`] the module is refused for.
    pub(crate) fn compile(
        &self,
        wasm: &[u8],
        fuel: u64,
        max_memory_bytes: u64,
    ) -> Result<Plugin, Reason> {
        if fuel == 0 {
            return Err(Reason::Limits("fuel must be greater than 0".into()));
        }
        let module = Module::new(&self.engine, wasm)
            .map_err(|err| Reason::Invalid(err.to_string().into()))?;
        for import in module.imports() {
            let allowed = is_allowed(import.module(), import.name())
                && matches!(import.ty(), ExternType::Func(_));
            if !allowed {
                return Err(Reason::ForbiddenImport {
                    module: import.module().into(),
                    name: import.name().into(),
                });
            }
        }
        let has_response = check_exports(&self.engine, &module)?;
        let initial = match module.get_export("memory") {
            Some(ExternType::Memory(memory)) => memory.minimum().saturating_mul(memory.page_size()),
            _ => return Err(Reason::Export("memory")),
        };
        if initial > max_memory_bytes {
            return Err(Reason::Limits(
                format!(
                    "declares {initial} bytes of initial memory, over max_memory_bytes {max_memory_bytes}"
                )
                .into(),
            ));
        }
        let pre = self
            .linker
            .instantiate_pre(&module)
            .map_err(|err| Reason::Invalid(err.to_string().into()))?;
        let mut hasher = std::hash::DefaultHasher::new();
        wasm.hash(&mut hasher);
        fuel.hash(&mut hasher);
        max_memory_bytes.hash(&mut hasher);
        Ok(Plugin {
            pre,
            fuel,
            max_memory: usize::try_from(max_memory_bytes).unwrap_or(usize::MAX),
            has_response,
            digest: hasher.finish(),
        })
    }
}

/// Checks the exports the host calls; whether `handle_response` is among them.
fn check_exports(engine: &Engine, module: &Module) -> Result<bool, Reason> {
    const I32: ValType = ValType::I32;
    let check = |name: &'static str,
                 params: &[ValType],
                 results: &[ValType],
                 required: bool|
     -> Result<bool, Reason> {
        match module.get_export(name) {
            None if required => Err(Reason::Export(name)),
            None => Ok(false),
            Some(ExternType::Func(actual))
                if FuncType::eq(
                    &actual,
                    &FuncType::new(engine, params.iter().cloned(), results.iter().cloned()),
                ) =>
            {
                Ok(true)
            }
            Some(_) => Err(Reason::Export(name)),
        }
    };
    check("handle_request", &[], &[ValType::I64], true)?;
    check("_initialize", &[], &[], false)?;
    check("_start", &[], &[], false)?;
    check("handle_response", &[I32, I32], &[], false)
}

fn link(engine: &Engine) -> wasmtime::Result<Linker<Host>> {
    let mut linker = Linker::new(engine);
    linker.func_wrap(MODULE, "enable_features", enable_features)?;
    linker.func_wrap(MODULE, "get_config", get_config)?;
    linker.func_wrap(MODULE, "log_enabled", log_enabled)?;
    linker.func_wrap(MODULE, "log", log)?;
    linker.func_wrap(MODULE, "get_method", get_method)?;
    linker.func_wrap(MODULE, "set_method", set_method)?;
    linker.func_wrap(MODULE, "get_uri", get_uri)?;
    linker.func_wrap(MODULE, "set_uri", set_uri)?;
    linker.func_wrap(MODULE, "get_protocol_version", get_protocol_version)?;
    linker.func_wrap(MODULE, "get_header_names", get_header_names)?;
    linker.func_wrap(MODULE, "get_header_values", get_header_values)?;
    linker.func_wrap(MODULE, "set_header_value", set_header_value)?;
    linker.func_wrap(MODULE, "add_header_value", add_header_value)?;
    linker.func_wrap(MODULE, "remove_header", remove_header)?;
    linker.func_wrap(MODULE, "read_body", read_body)?;
    linker.func_wrap(MODULE, "write_body", write_body)?;
    linker.func_wrap(MODULE, "get_status_code", get_status_code)?;
    linker.func_wrap(MODULE, "set_status_code", set_status_code)?;
    linker.func_wrap(MODULE, "get_source_addr", get_source_addr)?;
    wasi::link(&mut linker)?;
    wasi::link_unavailable(&mut linker)?;
    Ok(linker)
}

fn guest_memory(caller: &mut Caller<'_, Host>) -> wasmtime::Result<Memory> {
    memory(caller).ok_or_else(|| wasmtime::format_err!("the guest exports no memory"))
}

/// `len` bytes at `ptr` of guest memory.
fn bytes_at(guest: &[u8], ptr: u32, len: u32) -> wasmtime::Result<&[u8]> {
    region(guest, ptr, len).ok_or_else(|| wasmtime::format_err!("memory access out of bounds"))
}

/// Writes `bytes` at `buf` when they fit `limit`; always returns their length, so a guest
/// that passed too small a limit learns what to ask for.
fn write_out(guest: &mut [u8], buf: u32, limit: u32, bytes: &[u8]) -> wasmtime::Result<u32> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| wasmtime::format_err!("a value over 4 GiB cannot be returned"))?;
    if len == 0 || len > limit {
        return Ok(len);
    }
    let target = usize::try_from(buf)
        .ok()
        .and_then(|start| guest.get_mut(start..start.checked_add(bytes.len())?))
        .ok_or_else(|| wasmtime::format_err!("memory access out of bounds"))?;
    target.copy_from_slice(bytes);
    Ok(len)
}

/// The `count << 32 | len` of a NUL-terminated list, written when it fits.
fn write_list(
    guest: &mut [u8],
    buf: u32,
    limit: u32,
    count: usize,
    encoded: &[u8],
) -> wasmtime::Result<u64> {
    if count == 0 {
        return Ok(0);
    }
    let len = write_out(guest, buf, limit, encoded)?;
    let count = u32::try_from(count).map_err(|_| wasmtime::format_err!("too many values"))?;
    Ok(u64::from(count) << 32 | u64::from(len))
}

fn enable_features(_features: u32) -> u32 {
    FEATURE_BUFFER_REQUEST
}

fn get_config(mut caller: Caller<'_, Host>, buf: u32, limit: u32) -> wasmtime::Result<u32> {
    let memory = guest_memory(&mut caller)?;
    let (guest, host) = memory.data_and_store_mut(&mut caller);
    write_out(guest, buf, limit, &host.config)
}

/// The `tracing` level of an http-wasm log level (`-1` debug, `0` info, `1` warn, `2` error);
/// `None` for `none` (`3`) and above.
fn level_of(level: i32) -> Option<tracing::Level> {
    match level {
        ..=-1 => Some(tracing::Level::DEBUG),
        0 => Some(tracing::Level::INFO),
        1 => Some(tracing::Level::WARN),
        2 => Some(tracing::Level::ERROR),
        _ => None,
    }
}

fn log_enabled(level: i32) -> u32 {
    let enabled = match level_of(level) {
        Some(tracing::Level::DEBUG) => tracing::enabled!(tracing::Level::DEBUG),
        Some(tracing::Level::INFO) => tracing::enabled!(tracing::Level::INFO),
        Some(tracing::Level::WARN) => tracing::enabled!(tracing::Level::WARN),
        Some(_) => tracing::enabled!(tracing::Level::ERROR),
        None => false,
    };
    u32::from(enabled)
}

fn log(mut caller: Caller<'_, Host>, level: i32, ptr: u32, len: u32) -> wasmtime::Result<()> {
    let memory = guest_memory(&mut caller)?;
    let (guest, host) = memory.data_and_store_mut(&mut caller);
    let message = bytes_at(guest, ptr, len)?;
    // `Logging` counts `0` trace to `4` error.
    let level = match level_of(level) {
        Some(tracing::Level::DEBUG) => 1,
        Some(tracing::Level::INFO) => 2,
        Some(tracing::Level::WARN) => 3,
        Some(_) => 4,
        None => return Ok(()),
    };
    host.log.emit(level, message, false);
    Ok(())
}

fn get_method(mut caller: Caller<'_, Host>, buf: u32, limit: u32) -> wasmtime::Result<u32> {
    let memory = guest_memory(&mut caller)?;
    let (guest, host) = memory.data_and_store_mut(&mut caller);
    write_out(guest, buf, limit, host.method.as_str().as_bytes())
}

fn set_method(mut caller: Caller<'_, Host>, ptr: u32, len: u32) -> wasmtime::Result<()> {
    let memory = guest_memory(&mut caller)?;
    let (guest, host) = memory.data_and_store_mut(&mut caller);
    if host.phase != Phase::Request {
        return Err(wasmtime::format_err!(
            "the request has been sent: its method can no longer change"
        ));
    }
    let method = Method::from_bytes(bytes_at(guest, ptr, len)?)
        .map_err(|_| wasmtime::format_err!("not a method"))?;
    host.method = method.clone();
    host.method_set = Some(method);
    Ok(())
}

fn get_uri(mut caller: Caller<'_, Host>, buf: u32, limit: u32) -> wasmtime::Result<u32> {
    let memory = guest_memory(&mut caller)?;
    let (guest, host) = memory.data_and_store_mut(&mut caller);
    write_out(guest, buf, limit, host.uri.as_bytes())
}

fn set_uri(mut caller: Caller<'_, Host>, ptr: u32, len: u32) -> wasmtime::Result<()> {
    let memory = guest_memory(&mut caller)?;
    let (guest, host) = memory.data_and_store_mut(&mut caller);
    if host.phase != Phase::Request {
        return Err(wasmtime::format_err!(
            "the request has been sent: its URI can no longer change"
        ));
    }
    let text = std::str::from_utf8(bytes_at(guest, ptr, len)?)
        .map_err(|_| wasmtime::format_err!("the URI is not UTF-8"))?;
    let target: http::uri::PathAndQuery = text
        .parse()
        .map_err(|_| wasmtime::format_err!("not a path and query: {text:?}"))?;
    host.uri = target.as_str().to_owned();
    host.uri_set = Some(host.uri.clone());
    Ok(())
}

fn get_protocol_version(
    mut caller: Caller<'_, Host>,
    buf: u32,
    limit: u32,
) -> wasmtime::Result<u32> {
    let memory = guest_memory(&mut caller)?;
    let (guest, host) = memory.data_and_store_mut(&mut caller);
    write_out(guest, buf, limit, host.version.as_bytes())
}

fn get_source_addr(mut caller: Caller<'_, Host>, buf: u32, limit: u32) -> wasmtime::Result<u32> {
    let memory = guest_memory(&mut caller)?;
    let (guest, host) = memory.data_and_store_mut(&mut caller);
    write_out(guest, buf, limit, host.source.as_bytes())
}

fn get_header_names(
    mut caller: Caller<'_, Host>,
    kind: u32,
    buf: u32,
    limit: u32,
) -> wasmtime::Result<u64> {
    let memory = guest_memory(&mut caller)?;
    let (guest, host) = memory.data_and_store_mut(&mut caller);
    let Some(map) = host.map(kind)? else {
        return Ok(0);
    };
    let mut encoded = Vec::new();
    let mut count = 0;
    for name in map.keys() {
        encoded.extend_from_slice(name.as_str().as_bytes());
        encoded.push(0);
        count += 1;
    }
    write_list(guest, buf, limit, count, &encoded)
}

fn get_header_values(
    mut caller: Caller<'_, Host>,
    kind: u32,
    name: u32,
    name_len: u32,
    buf: u32,
    limit: u32,
) -> wasmtime::Result<u64> {
    let memory = guest_memory(&mut caller)?;
    let (guest, host) = memory.data_and_store_mut(&mut caller);
    let Some(map) = host.map(kind)? else {
        return Ok(0);
    };
    // A name that cannot be a header name has no values.
    let Ok(name) = HeaderName::from_bytes(bytes_at(guest, name, name_len)?) else {
        return Ok(0);
    };
    let mut encoded = Vec::new();
    let mut count = 0;
    for value in map.get_all(&name) {
        encoded.extend_from_slice(value.as_bytes());
        encoded.push(0);
        count += 1;
    }
    write_list(guest, buf, limit, count, &encoded)
}

/// Reads a header name and, when `value` is given, its value, and applies `change`.
fn change_header(
    mut caller: Caller<'_, Host>,
    kind: u32,
    change: &Change,
    name: (u32, u32),
    value: Option<(u32, u32)>,
) -> wasmtime::Result<()> {
    let memory = guest_memory(&mut caller)?;
    let (guest, host) = memory.data_and_store_mut(&mut caller);
    let name = HeaderName::from_bytes(bytes_at(guest, name.0, name.1)?)
        .map_err(|_| wasmtime::format_err!("not a header name"))?;
    let value = match value {
        Some((ptr, len)) => Some(
            HeaderValue::from_bytes(bytes_at(guest, ptr, len)?)
                .map_err(|_| wasmtime::format_err!("not a header value"))?,
        ),
        None => None,
    };
    host.change(kind, change, name, value)
}

fn set_header_value(
    caller: Caller<'_, Host>,
    kind: u32,
    name: u32,
    name_len: u32,
    value: u32,
    value_len: u32,
) -> wasmtime::Result<()> {
    change_header(
        caller,
        kind,
        &Change::Set,
        (name, name_len),
        Some((value, value_len)),
    )
}

fn add_header_value(
    caller: Caller<'_, Host>,
    kind: u32,
    name: u32,
    name_len: u32,
    value: u32,
    value_len: u32,
) -> wasmtime::Result<()> {
    change_header(
        caller,
        kind,
        &Change::Add,
        (name, name_len),
        Some((value, value_len)),
    )
}

fn remove_header(
    caller: Caller<'_, Host>,
    kind: u32,
    name: u32,
    name_len: u32,
) -> wasmtime::Result<()> {
    change_header(caller, kind, &Change::Remove, (name, name_len), None)
}

fn read_body(
    mut caller: Caller<'_, Host>,
    kind: u32,
    buf: u32,
    limit: u32,
) -> wasmtime::Result<u64> {
    let memory = guest_memory(&mut caller)?;
    let (guest, host) = memory.data_and_store_mut(&mut caller);
    if limit == 0 {
        return Err(wasmtime::format_err!("read_body with a zero buf_limit"));
    }
    const EOF: u64 = 1 << 32;
    match kind {
        // Nothing of a response is buffered: the guest reads it as empty.
        KIND_RESPONSE => Ok(EOF),
        KIND_REQUEST => {
            let body = match &host.body {
                BodyIn::Absent => return Ok(EOF),
                BodyIn::Unread => return Err(wasmtime::Error::new(NeedBody)),
                BodyIn::Held(body) => body,
            };
            let rest = body.get(host.read..).unwrap_or_default();
            let take = rest.len().min(usize::try_from(limit).unwrap_or(usize::MAX));
            let chunk = rest.get(..take).unwrap_or_default();
            let target = usize::try_from(buf)
                .ok()
                .and_then(|start| guest.get_mut(start..start.checked_add(take)?))
                .ok_or_else(|| wasmtime::format_err!("memory access out of bounds"))?;
            target.copy_from_slice(chunk);
            host.read += take;
            let eof = host.read >= body.len();
            // `take` is at most `limit`, a `u32`.
            Ok(if eof { EOF } else { 0 } | u64::try_from(take).unwrap_or(0))
        }
        other => Err(wasmtime::format_err!("{other} is not a body kind")),
    }
}

fn write_body(mut caller: Caller<'_, Host>, kind: u32, ptr: u32, len: u32) -> wasmtime::Result<()> {
    let memory = guest_memory(&mut caller)?;
    let (guest, host) = memory.data_and_store_mut(&mut caller);
    let chunk = bytes_at(guest, ptr, len)?;
    let out = match kind {
        KIND_REQUEST if host.phase == Phase::Request => &mut host.body_out,
        KIND_REQUEST => {
            return Err(wasmtime::format_err!(
                "the request has been sent: its body can no longer change"
            ));
        }
        KIND_RESPONSE if host.phase == Phase::Request => &mut host.response_body,
        KIND_RESPONSE => {
            return Err(wasmtime::format_err!(
                "write_body on a response needs feature_buffer_response, which podgate does not grant"
            ));
        }
        other => return Err(wasmtime::format_err!("{other} is not a body kind")),
    };
    let out = out.get_or_insert_with(Vec::new);
    if out.len().saturating_add(chunk.len()) > MAX_WRITE_BODY {
        return Err(wasmtime::format_err!(
            "more than {MAX_WRITE_BODY} bytes written to a body"
        ));
    }
    out.extend_from_slice(chunk);
    Ok(())
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "a host function is given its Caller by value"
)]
fn get_status_code(caller: Caller<'_, Host>) -> u32 {
    u32::from(caller.data().status)
}

fn set_status_code(mut caller: Caller<'_, Host>, status: u32) -> wasmtime::Result<()> {
    let status = u16::try_from(status)
        .ok()
        .filter(|status| StatusCode::from_u16(*status).is_ok())
        .ok_or_else(|| wasmtime::format_err!("{status} is not a status code"))?;
    let host = caller.data_mut();
    host.status = status;
    host.status_set = true;
    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;

    fn compile(wat: &str) -> Result<Plugin, Reason> {
        Compiler::new().expect("engine").compile(
            &wat::parse_str(wat).expect("wat"),
            1_000_000,
            1 << 20,
        )
    }

    fn view(body: BodyIn) -> RequestView {
        let mut headers = HeaderMap::new();
        headers.insert("x-a", HeaderValue::from_static("1"));
        headers.append("x-a", HeaderValue::from_static("2"));
        RequestView {
            method: Method::POST,
            uri: "/p?q=1".to_owned(),
            version: "HTTP/1.1",
            headers,
            source: "10.0.0.1:5000".to_owned(),
            body,
        }
    }

    fn call() -> Call {
        Call {
            app: "a".into(),
            tenant: "t".into(),
            config: Arc::from(&b"{\"k\":1}"[..]),
        }
    }

    fn done(outcome: Outcome) -> Done {
        match outcome {
            Outcome::Done(done) => *done,
            Outcome::NeedBody => panic!("asked for the body"),
        }
    }

    /// A guest that returns `next = 1` and does nothing else.
    const PASS: &str = r#"(module
        (memory (export "memory") 1)
        (func (export "handle_request") (result i64) (i64.const 1)))"#;

    #[test]
    fn a_guest_that_passes_changes_nothing() {
        let plugin = compile(PASS).expect("compiles");
        let finished = done(
            plugin
                .handle_request(call(), view(BodyIn::Absent))
                .expect("runs"),
        );
        assert!(finished.next);
        assert!(finished.answer.is_none() && finished.live.is_none());
        assert!(finished.edits.headers.is_empty() && finished.edits.body.is_none());
    }

    #[test]
    fn the_request_is_read_with_count_and_length() {
        // Reads the values of `x-a` into memory at 100 and returns their count_len as the
        // status of a local answer: 2 values, `1\\0 2\\0` is 4 bytes.
        let plugin = compile(
            r#"(module
            (import "http_handler" "get_header_values" (func $values (param i32 i32 i32 i32 i32) (result i64)))
            (import "http_handler" "set_status_code" (func $status (param i32)))
            (memory (export "memory") 1)
            (data (i32.const 0) "x-A")
            (func (export "handle_request") (result i64)
              (local $cl i64)
              (local.set $cl (call $values (i32.const 0) (i32.const 0) (i32.const 3) (i32.const 100) (i32.const 16)))
              ;; 2 << 32 | 4
              (if (i64.eq (local.get $cl) (i64.const 8589934596))
                (then (call $status (i32.const 204)))
                (else (call $status (i32.const 500))))
              (i64.const 0)))"#,
        )
        .expect("compiles");
        let finished = done(
            plugin
                .handle_request(call(), view(BodyIn::Absent))
                .expect("runs"),
        );
        assert!(!finished.next);
        assert_eq!(finished.answer.expect("answer").status.as_u16(), 204);
    }

    #[test]
    fn too_small_a_buffer_reports_the_length_and_writes_nothing() {
        // get_uri with limit 2: `/p?q=1` is 6 bytes. The guest answers with that length.
        let plugin = compile(
            r#"(module
            (import "http_handler" "get_uri" (func $uri (param i32 i32) (result i32)))
            (import "http_handler" "set_status_code" (func $status (param i32)))
            (memory (export "memory") 1)
            (func (export "handle_request") (result i64)
              (call $status (i32.add (i32.const 200) (call $uri (i32.const 0) (i32.const 2))))
              (i64.const 0)))"#,
        )
        .expect("compiles");
        let finished = done(
            plugin
                .handle_request(call(), view(BodyIn::Absent))
                .expect("runs"),
        );
        assert_eq!(finished.answer.expect("answer").status.as_u16(), 206);
    }

    #[test]
    fn handle_response_gets_the_ctx_and_whether_the_request_failed() {
        // ctx 5, next = 1. handle_response sets the status to 200 + ctx + is_error.
        let plugin = compile(
            r#"(module
            (import "http_handler" "set_status_code" (func $status (param i32)))
            (memory (export "memory") 1)
            (func (export "handle_request") (result i64)
              (i64.or (i64.shl (i64.const 5) (i64.const 32)) (i64.const 1)))
            (func (export "handle_response") (param $ctx i32) (param $error i32)
              (call $status (i32.add (i32.add (i32.const 200) (local.get $ctx)) (local.get $error)))))"#,
        )
        .expect("compiles");
        let run = || {
            done(
                plugin
                    .handle_request(call(), view(BodyIn::Absent))
                    .expect("runs"),
            )
            .live
            .expect("an instance waits for the response")
        };
        let ok = run()
            .handle_response(200, HeaderMap::new(), false)
            .expect("runs");
        assert_eq!(ok.status.map(|status| status.as_u16()), Some(205));
        let failed = run()
            .handle_response(0, HeaderMap::new(), true)
            .expect("runs");
        assert_eq!(failed.status.map(|status| status.as_u16()), Some(206));
    }

    #[test]
    fn a_body_read_asks_for_the_body_and_a_second_run_gets_it() {
        // Reads the body into memory 0 and answers with its first byte as the status offset.
        let plugin = compile(
            r#"(module
            (import "http_handler" "read_body" (func $read (param i32 i32 i32) (result i64)))
            (import "http_handler" "set_status_code" (func $status (param i32)))
            (memory (export "memory") 1)
            (func (export "handle_request") (result i64)
              (drop (call $read (i32.const 0) (i32.const 0) (i32.const 16)))
              (call $status (i32.add (i32.const 400) (i32.load8_u (i32.const 0))))
              (i64.const 0)))"#,
        )
        .expect("compiles");
        let first = plugin
            .handle_request(call(), view(BodyIn::Unread))
            .expect("runs");
        assert!(matches!(first, Outcome::NeedBody), "{first:?}");
        let held = BodyIn::Held(Bytes::from_static(&[7, 8]));
        let second = done(plugin.handle_request(call(), view(held)).expect("runs"));
        assert_eq!(second.answer.expect("answer").status.as_u16(), 407);
        let none = done(
            plugin
                .handle_request(call(), view(BodyIn::Absent))
                .expect("runs"),
        );
        assert_eq!(
            none.answer.expect("answer").status.as_u16(),
            400,
            "memory starts zeroed"
        );
    }

    #[test]
    fn read_body_sets_the_eof_bit_on_the_last_chunk_only_and_continues_where_it_stopped() {
        // The 6-byte body `abcdef` is read in two 4-byte reads. The guest keeps what each read
        // returned (the bytes at 0 and 16, the EOF bit of each) and writes them as the body:
        // `abcd`, `ef`, then the two bits and the two counts.
        let plugin = compile(
            r#"(module
            (import "http_handler" "read_body" (func $read (param i32 i32 i32) (result i64)))
            (import "http_handler" "write_body" (func $write (param i32 i32 i32)))
            (memory (export "memory") 1)
            (func (export "handle_request") (result i64)
              (local $first i64) (local $second i64)
              (local.set $first (call $read (i32.const 0) (i32.const 0) (i32.const 4)))
              (local.set $second (call $read (i32.const 0) (i32.const 16) (i32.const 4)))
              (i32.store8 (i32.const 32) (i32.wrap_i64 (i64.shr_u (local.get $first) (i64.const 32))))
              (i32.store8 (i32.const 33) (i32.wrap_i64 (i64.shr_u (local.get $second) (i64.const 32))))
              (i32.store8 (i32.const 34) (i32.wrap_i64 (local.get $first)))
              (i32.store8 (i32.const 35) (i32.wrap_i64 (local.get $second)))
              (call $write (i32.const 0) (i32.const 0) (i32.const 4))
              (call $write (i32.const 0) (i32.const 16) (i32.const 2))
              (call $write (i32.const 0) (i32.const 32) (i32.const 4))
              (i64.const 1)))"#,
        )
        .expect("compiles");
        let held = BodyIn::Held(Bytes::from_static(b"abcdef"));
        let finished = done(plugin.handle_request(call(), view(held)).expect("runs"));
        assert_eq!(
            finished.edits.body.as_deref(),
            Some(&b"abcdef\x00\x01\x04\x02"[..]),
            "`abcd` then `ef` (the second read continues at offset 4), EOF bits [0, 1] (only the \
             read that reaches the end of the body sets it), counts [4, 2]"
        );
    }

    #[test]
    fn write_body_refuses_more_than_128_kib() {
        // 3 pages of memory. One write of exactly 128 KiB fits; one more byte does not.
        let guest = |bytes: u32| {
            format!(
                r#"(module
                (import "http_handler" "write_body" (func $write (param i32 i32 i32)))
                (memory (export "memory") 3)
                (func (export "handle_request") (result i64)
                  (call $write (i32.const 0) (i32.const 0) (i32.const 131072))
                  (call $write (i32.const 0) (i32.const 0) (i32.const {bytes}))
                  (i64.const 1)))"#
            )
        };
        let fits = compile(&guest(0)).expect("compiles");
        let finished = done(
            fits.handle_request(call(), view(BodyIn::Absent))
                .expect("runs"),
        );
        assert_eq!(finished.edits.body.map(|body| body.len()), Some(131_072));

        let over = compile(&guest(1)).expect("compiles");
        let err = over
            .handle_request(call(), view(BodyIn::Absent))
            .expect_err("131073 bytes written to a body are refused");
        assert!(
            format!("{err:#}").contains("more than 131072 bytes written to a body"),
            "the guest's error names the cap: {err:#}"
        );
    }

    #[test]
    fn an_import_podgate_does_not_provide_is_refused_at_load() {
        let err = compile(
            r#"(module
            (import "http_handler" "get_remote_secret" (func))
            (memory (export "memory") 1)
            (func (export "handle_request") (result i64) (i64.const 1)))"#,
        )
        .expect_err("refused");
        assert!(
            matches!(&err, Reason::ForbiddenImport { name, .. } if &**name == "get_remote_secret"),
            "{err:?}"
        );
        let wasi = compile(
            r#"(module
            (import "wasi_snapshot_preview1" "sock_accept" (func (param i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (func (export "handle_request") (result i64) (i64.const 1)))"#,
        )
        .expect_err("refused");
        assert!(matches!(wasi, Reason::ForbiddenImport { .. }), "{wasi:?}");
    }

    #[test]
    fn the_exports_the_host_calls_are_required_and_typed() {
        assert!(matches!(
            compile(r#"(module (memory (export "memory") 1))"#),
            Err(Reason::Export("handle_request"))
        ));
        assert!(matches!(
            compile(
                r#"(module (memory (export "memory") 1)
                (func (export "handle_request") (result i32) (i32.const 1)))"#
            ),
            Err(Reason::Export("handle_request"))
        ));
        assert!(matches!(
            compile(
                r#"(module
                (func (export "handle_request") (result i64) (i64.const 1)))"#
            ),
            Err(Reason::Export("memory"))
        ));
    }

    #[test]
    fn running_out_of_fuel_is_an_error_not_a_hang() {
        let plugin = Compiler::new()
            .expect("engine")
            .compile(
                &wat::parse_str(
                    r#"(module (memory (export "memory") 1)
                    (func (export "handle_request") (result i64) (loop (br 0)) (i64.const 1)))"#,
                )
                .expect("wat"),
                10_000,
                1 << 20,
            )
            .expect("compiles");
        let err = plugin
            .handle_request(call(), view(BodyIn::Absent))
            .expect_err("out of fuel");
        assert!(err.downcast_ref::<NeedBody>().is_none(), "{err}");
    }

    #[test]
    fn an_exit_of_zero_ends_a_command_start_normally() {
        let plugin = compile(
            r#"(module
            (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
            (memory (export "memory") 1)
            (func (export "_start") (call $exit (i32.const 0)))
            (func (export "handle_request") (result i64) (i64.const 1)))"#,
        )
        .expect("compiles");
        assert!(
            done(
                plugin
                    .handle_request(call(), view(BodyIn::Absent))
                    .expect("runs")
            )
            .next
        );
        let failing = compile(
            r#"(module
            (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
            (memory (export "memory") 1)
            (func (export "_start") (call $exit (i32.const 3)))
            (func (export "handle_request") (result i64) (i64.const 1)))"#,
        )
        .expect("compiles");
        assert!(
            failing
                .handle_request(call(), view(BodyIn::Absent))
                .is_err()
        );
    }
}
