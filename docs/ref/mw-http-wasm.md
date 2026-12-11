# Middleware `http_wasm`

Reference for the kind in `src/middleware/http_wasm.rs` (with the operator's modules in `src/middleware/http_wasm/plugins.rs` and the host of the ABI in `src/wasm/http_handler.rs`). The model it plugs into is in `docs/architecture.md` (`### Middlewares`, rule 4).

Runs a Traefik WASM plugin: a module that speaks the [http-wasm HTTP handler ABI](https://http-wasm.io/http-handler-abi/), the ABI Traefik's `runtime: wasm` plugins are written against. A module built for Traefik (the `plugindemowasm` demo, built with TinyGo, was loaded and run unchanged) runs here with no change. It is a second WASM kind next to `wasm` (proxy-wasm, request head only, the module in the snapshot): the two share the engine, the fuel and the worker pool, and nothing else.

```json
{
  "name": "demo",
  "type": "http_wasm",
  "plugin": "demo",
  "config": { "headers": { "X-Demo": "test" } }
}
```

| Field | Meaning |
|---|---|
| `plugin` | Required. A name the operator declared in `HTTP_WASM_PLUGINS_FILE`: 1 to 64 bytes of `a-z`, `0-9`, `_` and `-`. |
| `config` | Optional JSON, at most 16 KiB serialized. What the guest's `get_config` returns, as JSON text. `null` or absent: the guest reads zero bytes. |

Unknown fields are `invalid_middleware`. A tenant never supplies a module: it names one the operator reviewed and listed for it.

## The operator's modules

`HTTP_WASM_PLUGINS_FILE`, read once at startup:

```json
{ "demo": { "path": "/etc/podgate/wasm/demo.wasm", "tenants": ["team-7"], "fuel": 50000000, "max_memory_bytes": 16777216 } }
```

| Key | Meaning |
|---|---|
| name | 1 to 64 of `a-z`, `0-9`, `_` and `-`. At most 256 entries. |
| `path` | A WebAssembly binary of at most 32 MiB. |
| `tenants` | 1 to 4096 tenant ids that may name the plugin. |
| `fuel` | Instructions one request may execute, 1 to 10^10. Default 50000000. Running out is a `500`. |
| `max_memory_bytes` | Linear memory one request may hold, 64 KiB to 256 MiB. Default 16777216. A `memory.grow` past it is a trap, and a module that declares more initial memory is refused at startup. Charged to the tenant's `max_buffer_bytes` while an instance is alive. |

Every module is compiled at startup. A file that is not valid, a bad entry, a module that is not valid WebAssembly, lacks an export, has an import podgate does not provide, or declares more memory than its limit stops startup, and the error names the variable, the entry and the module. A snapshot that names an unknown plugin is refused with `unknown_http_wasm_plugin`, and one that names a plugin that does not list its tenant with `http_wasm_plugin_forbidden`.

## What the module may import and export

Exports: `memory`, `handle_request() -> i64` and, optionally, `handle_response(req_ctx i32, is_error i32)`. A module that exports `_initialize` or `_start` has it run first, on every fresh instance (TinyGo and Go register their handlers there). `proc_exit(0)` ends a start function normally; any other code, or a call from a handler, is a trap.

Imports are the host functions below from module `http_handler`, the same WASI stubs as the `wasm` kind (`docs/architecture.md`, `src/wasm/wasi.rs`: clocks, entropy, empty environment and arguments, `fd_write` for stdout and stderr to the log, `sched_yield`, `proc_exit`), and the file functions a Go or TinyGo runtime links without using (`fd_close`, `fd_read`, `path_open` and the rest of `UNAVAILABLE` in `src/wasm/wasi.rs`), which answer `ENOSYS`. There are no sockets, no files and no callouts. Any other import is refused at startup.

| Import | Behaviour |
|---|---|
| `enable_features` | Returns `1` (`feature_buffer_request`): a request body can always be read. `feature_buffer_response` and `feature_trailers` are never granted. |
| `get_config` | The middleware's `config` as JSON text. |
| `log_enabled`, `log` | `tracing`, tagged with the app and tenant, through the budget of the `wasm` kind: 32 lines and 4 KiB per run. |
| `get_method`, `set_method`, `get_uri`, `set_uri`, `get_protocol_version` | The request. The URI is the path and query, `/` when empty; `set_uri` takes a path and query and replaces both. `HTTP/1.1` or `HTTP/2.0`. |
| `get_source_addr` | `ip:port` of the client: the address podgate resolved (`docs/ref/client-ip.md`). The port is the connection's when the resolved address is the connection's, else `0`. |
| `get_header_names`, `get_header_values`, `set_header_value`, `add_header_value`, `remove_header` | Request (`0`) and response (`1`) headers. Trailer kinds (`2`, `3`) read as empty and trap on a write. At most 256 changes per run. |
| `read_body`, `write_body` | See below. |
| `get_status_code`, `set_status_code` | The response status. |

A call with a bad argument (memory out of bounds, a header name or value that is not one, a zero `buf_limit` for `read_body`) traps, as the ABI says a failing host call does.

## A request

1. The guest's `handle_request` runs on a fresh instance in the blocking pool, under `WASM_MAX_CONCURRENT` workers and `WASM_QUEUE_TIMEOUT_MS` (`503` with `retry-after` when none is free or the tenant's buffer budget cannot hold `max_memory_bytes`).
2. It returns `ctx << 32 | next`.
   - `next = 0`: the response the guest wrote answers the client: `set_status_code` (default `200`), response headers, and `write_body(response)`. Its `Content-Length` is the length of the body, whatever the guest set. The request goes no further, and the changes the guest made to the request are dropped.
   - `next = 1`: the request goes on with the changes the guest made to its method, URI, headers and body. Response headers the guest set are applied to the upstream's response.
3. When `next = 1` and the module exports `handle_response`, the instance stays alive until the upstream's response head arrives, then `handle_response(ctx, 0)` runs on it in the same store, so the memory the guest wrote is still there and the fuel is one budget for the whole request. It may read and change the response status and headers. A request that ends without a response head the guest could see (the upstream refused the connection or timed out, a later stage answered, an error page replaced the response) still gets `handle_response(ctx, 1)`, as the ABI says: after the client has been answered, on a task of its own, with `get_status_code` returning the status the client got (`0` when none was written) and no response headers. What the guest does to the response is dropped.

### The request body

`read_body(request)` reads from the held body, which is at most 64 KiB (`413` over, `408` when the client is too slow). A guest that never reads the body leaves it streaming and unlimited.

A body arrives from the client asynchronously, and a run cannot wait for it. The first run therefore stops at the first `read_body` of a body that has not been read, podgate reads the body (charging it to the tenant's buffer budget), and the run starts again from a fresh instance with the body. A run changes nothing outside its store until it ends, so the stopped one leaves no trace, except that `_initialize`, `_start` and the guest's code up to the read run twice and its log lines come out twice (each run has its own log budget). A guest must therefore not depend on running once.

`write_body(request)` replaces the body the upstream gets: the first call starts the new body, later calls append. The request's `Content-Length` becomes the new length and `Transfer-Encoding` is removed, so a `GET` may be given a body. At most 128 KiB in total, as for a response body.

### Framing

`Content-Length` and `Transfer-Encoding` the guest sets or removes on the request or on the upstream's response are not applied (the guest's own view of the headers shows them changed). The framing is podgate's.

### What is not provided

- **`feature_buffer_response`.** The response body is never buffered. `read_body(response)` reads as empty (end of stream), and `write_body(response)` in `handle_response` traps. A guest can answer with its own body only from `handle_request` with `next = 0`. A guest that changes the status in `handle_response` is applied (the head has not been sent).
- **Trailers.**

## Where it sits in a chain

A request hook, an upstream-request hook, a request-body hook, and a response-head phase after the chain's `response_head` hooks and the `plugin` kind's. Response phases run last stage first, as every response hook does. Two stages that rewrite the request body compose in chain order: each sees the body the earlier one left.

## Metrics, logs and secrets

- The `config` of the middleware can hold a secret. It is never in a log line, `Debug` output, the overview or an explain document: those show the plugin's name and the size of its config.
- The module's path is the operator's and is shown nowhere.
- A failed run answers `500 {"error":"internal error"}` and logs the cause with the app. A refused run answers `503`.

## Posture

`POST /v1/snapshot/plan` lists these under `posture_changes`:

| Kind | When |
|---|---|
| `http_wasm_removed` | The stage is gone: the plugin's checks no longer run. |
| `http_wasm_changed` | The plugin it names, its module, its limits or its config changed. |

## Compared with Traefik and Caddy

Traefik loads the module from the plugin catalog (the Plugin Catalog or a local file) with wazero and gives it `buffer_response`; podgate loads the operator's file with wasmtime, bounds every run with fuel and a memory charge, and never buffers a response. Caddy has no http-wasm host. The provider's Traefik translator still maps `plugin` to the Yaegi `plugin` kind and does not emit `http_wasm`.

## Checked with a real plugin

`github.com/traefik/plugindemowasm` (TinyGo 0.44 with `-buildmode=c-shared -scheduler=none -target=wasi`, 660 KiB) was loaded through `HTTP_WASM_PLUGINS_FILE` with `{"headers": {"X-Demo": "test", "X-Other": "two"}}` as `config`, and both headers appeared on the request the upstream received. A request through it cost about 0.8 ms in a debug build, a fresh instance and `_initialize` included.
