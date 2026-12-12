//! The `http_wasm` middleware end to end on the real binary: Traefik-style WASM plugins that speak
//! the http-wasm ABI, written here in WAT. What a plugin may do to a request (headers, method,
//! URI, body), how it answers one itself, `handle_response` on the upstream's head, the limits
//! that end a run, the operator's file that names the modules, and the plan's posture. The engine
//! is unit-tested in `src/wasm/http_handler.rs`.

use crate::common;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use common::heads::HeadUpstream;
use common::{Podgate, app, serving, snapshot, with_middleware};
use serde_json::{Value, json};

/// A file of its own for one test, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn write(name: &str, extension: &str, contents: &[u8]) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "podgate-http-wasm-{name}-{}-{}.{extension}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, contents).expect("write");
        Self(path)
    }

    fn text(&self) -> &str {
        self.0.to_str().expect("utf-8")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        drop(std::fs::remove_file(&self.0));
    }
}

/// The module of a plugin, assembled from `wat`.
fn module(name: &str, wat: &str) -> Scratch {
    Scratch::write(name, "wasm", &wat::parse_str(wat).expect("valid WAT"))
}

/// The operator's file with one plugin, `demo`, for `tenants`.
fn plugins_file(module: &Scratch, tenants: &[&str], fuel: u64) -> Scratch {
    Scratch::write(
        "plugins",
        "json",
        json!({"demo": {"path": module.text(), "tenants": tenants, "fuel": fuel, "max_memory_bytes": 524_288}})
            .to_string()
            .as_bytes(),
    )
}

struct Rig {
    podgate: Podgate,
    upstream: HeadUpstream,
    _module: Scratch,
    _file: Scratch,
}

async fn start_with(wat: &str, config: Value, fuel: u64) -> Rig {
    start_budgeted(wat, config, fuel, None).await
}

/// [`start_with`], with the tenant's buffer budget set to `max_buffer_bytes` when given.
async fn start_budgeted(wat: &str, config: Value, fuel: u64, max_buffer_bytes: Option<u64>) -> Rig {
    let module = module("guest", wat);
    let file = plugins_file(&module, &["t1"], fuel);
    let podgate = Podgate::start_with_env(&[("HTTP_WASM_PLUGINS_FILE", file.text())]).await;
    let upstream = HeadUpstream::start().await;
    let guarded = with_middleware(
        app("a", &["a.test"], &[serving("r1", upstream.addr)]),
        "demo",
        "http_wasm",
        json!({"plugin": "demo", "config": config}),
    );
    let mut pushed = snapshot(1, &[guarded]);
    if let Some(bytes) = max_buffer_bytes {
        pushed["tenants"][0]["budget"]["max_buffer_bytes"] = json!(bytes);
    }
    let response = podgate.push_snapshot(&pushed).await;
    assert_eq!(response.status, 200, "{response:?}");
    Rig {
        podgate,
        upstream,
        _module: module,
        _file: file,
    }
}

/// The instance memory a plugin is charged per run: `max_memory_bytes` of [`plugins_file`].
const INSTANCE_BYTES: u64 = 524_288;

/// Value of the series `name{tenant="t1"}` in the proxy's metrics.
async fn series(podgate: &Podgate, name: &str) -> u64 {
    let prefix = format!("{name}{{tenant=\"t1\"}} ");
    let metrics = podgate.admin_get("/metrics").await.body;
    metrics
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .map_or(0, |value| value.parse().expect("integer sample"))
}

async fn start(wat: &str) -> Rig {
    start_with(wat, json!({}), 50_000_000).await
}

/// The imports every guest below uses, with the memory they share.
const PRELUDE: &str = r#"
  (import "http_handler" "get_config" (func $get_config (param i32 i32) (result i32)))
  (import "http_handler" "get_method" (func $get_method (param i32 i32) (result i32)))
  (import "http_handler" "set_method" (func $set_method (param i32 i32)))
  (import "http_handler" "get_uri" (func $get_uri (param i32 i32) (result i32)))
  (import "http_handler" "set_uri" (func $set_uri (param i32 i32)))
  (import "http_handler" "get_protocol_version" (func $get_protocol_version (param i32 i32) (result i32)))
  (import "http_handler" "get_source_addr" (func $get_source_addr (param i32 i32) (result i32)))
  (import "http_handler" "set_header_value" (func $set_header_value (param i32 i32 i32 i32 i32)))
  (import "http_handler" "add_header_value" (func $add_header_value (param i32 i32 i32 i32 i32)))
  (import "http_handler" "get_header_values" (func $get_header_values (param i32 i32 i32 i32 i32) (result i64)))
  (import "http_handler" "read_body" (func $read_body (param i32 i32 i32) (result i64)))
  (import "http_handler" "write_body" (func $write_body (param i32 i32 i32)))
  (import "http_handler" "get_status_code" (func $get_status_code (result i32)))
  (import "http_handler" "set_status_code" (func $set_status_code (param i32)))
  (import "http_handler" "log" (func $log (param i32 i32 i32)))
  (import "http_handler" "enable_features" (func $enable_features (param i32) (result i32)))
  (memory (export "memory") 2)
"#;

fn guest(data: &str, body: &str) -> String {
    format!("(module {PRELUDE} {data} {body})")
}

#[tokio::test]
async fn http_wasm_adds_a_request_header_and_reads_its_config() {
    // Sets `x-wasm: yes` and copies the config JSON the middleware was given into `x-config`.
    let wat = guest(
        r#"(data (i32.const 0) "x-wasm")
           (data (i32.const 8) "yes")
           (data (i32.const 16) "x-config")"#,
        r#"(func (export "handle_request") (result i64)
             (local $n i32)
             (call $set_header_value (i32.const 0) (i32.const 0) (i32.const 6) (i32.const 8) (i32.const 3))
             (local.set $n (call $get_config (i32.const 1024) (i32.const 512)))
             (call $set_header_value (i32.const 0) (i32.const 16) (i32.const 8) (i32.const 1024) (local.get $n))
             (i64.const 1))"#,
    );
    let rig = start_with(&wat, json!({"greeting": "hello"}), 50_000_000).await;
    let response = rig.podgate.get("a.test", "/").await;
    assert_eq!((response.status, response.body.as_str()), (200, "ok"));
    let head = rig.upstream.last().to_ascii_lowercase();
    assert!(head.contains("x-wasm: yes\r\n"), "{head}");
    assert!(
        head.contains(r#"x-config: {"greeting":"hello"}"#),
        "the guest got the config as JSON: {head}"
    );
}

#[tokio::test]
async fn http_wasm_answers_the_request_itself_and_the_upstream_never_sees_it() {
    // 403, a body and a header, with a `content-length` that lies: the framing is podgate's.
    let wat = guest(
        r#"(data (i32.const 0) "x-who")
           (data (i32.const 8) "wasm")
           (data (i32.const 16) "denied")
           (data (i32.const 32) "content-length")
           (data (i32.const 48) "999")"#,
        r#"(func (export "handle_request") (result i64)
             (call $set_status_code (i32.const 403))
             (call $set_header_value (i32.const 1) (i32.const 0) (i32.const 5) (i32.const 8) (i32.const 4))
             (call $set_header_value (i32.const 1) (i32.const 32) (i32.const 14) (i32.const 48) (i32.const 3))
             (call $write_body (i32.const 1) (i32.const 16) (i32.const 6))
             (i64.const 0))"#,
    );
    let rig = start(&wat).await;
    let response = rig.podgate.get("a.test", "/").await;
    assert_eq!(response.status, 403, "{response:?}");
    assert_eq!(response.body, "denied");
    assert_eq!(response.header("x-who"), Some("wasm"));
    assert!(
        rig.upstream.heads().is_empty(),
        "next = 0 stops the request"
    );
    assert_eq!(
        response.header("content-length"),
        Some("6"),
        "the framing is podgate's: the length of `denied`, not the guest's 999: {response:?}"
    );
}

#[tokio::test]
async fn http_wasm_handle_response_changes_the_head_it_gets_in_the_same_instance() {
    // handle_request returns ctx 7 with next = 1. handle_response checks the ctx, sets a header
    // and, when the upstream said 200, makes it 202. Memory written in handle_request is still
    // there: the instance is the same.
    let wat = guest(
        r#"(data (i32.const 0) "x-seen")
           (data (i32.const 8) "after")
           (global $remembered (mut i32) (i32.const 0))"#,
        r#"(func (export "handle_request") (result i64)
             (global.set $remembered (i32.const 41))
             (i64.or (i64.shl (i64.const 7) (i64.const 32)) (i64.const 1)))
           (func (export "handle_response") (param $ctx i32) (param $error i32)
             (if (i32.ne (local.get $ctx) (i32.const 7)) (then unreachable))
             (if (i32.ne (global.get $remembered) (i32.const 41)) (then unreachable))
             (if (i32.ne (local.get $error) (i32.const 0)) (then unreachable))
             (call $set_header_value (i32.const 1) (i32.const 0) (i32.const 6) (i32.const 8) (i32.const 5))
             (if (i32.eq (call $get_status_code) (i32.const 200))
               (then (call $set_status_code (i32.const 202)))))"#,
    );
    let rig = start(&wat).await;
    let response = rig.podgate.get("a.test", "/").await;
    assert_eq!(response.status, 202, "{response:?}");
    assert_eq!(response.body, "ok", "the upstream's body is untouched");
    assert_eq!(response.header("x-seen"), Some("after"));
    assert_eq!(rig.upstream.heads().len(), 1);
}

#[tokio::test]
async fn http_wasm_a_response_header_set_in_handle_request_reaches_the_client() {
    let wat = guest(
        r#"(data (i32.const 0) "x-early")
           (data (i32.const 8) "1")"#,
        r#"(func (export "handle_request") (result i64)
             (call $set_header_value (i32.const 1) (i32.const 0) (i32.const 7) (i32.const 8) (i32.const 1))
             (i64.const 1))"#,
    );
    let rig = start(&wat).await;
    let response = rig.podgate.get("a.test", "/").await;
    assert_eq!(response.status, 200, "{response:?}");
    assert_eq!(response.header("x-early"), Some("1"));
}

/// A guest that sets `name: value` on the response in `handle_response`.
fn response_header_guest(name: &str, value: &str) -> String {
    guest(
        &format!(
            r#"(data (i32.const 0) "{name}")
               (data (i32.const 32) "{value}")"#
        ),
        &format!(
            r#"(func (export "handle_request") (result i64) (i64.const 1))
               (func (export "handle_response") (param i32 i32)
                 (call $set_header_value (i32.const 1) (i32.const 0) (i32.const {}) (i32.const 32) (i32.const {})))"#,
            name.len(),
            value.len()
        ),
    )
}

#[tokio::test]
async fn http_wasm_a_framing_header_a_plugin_sets_on_the_response_never_reaches_the_client() {
    // The upstream's answer is `ok` with `Content-Length: 2`.
    for (name, value) in [("content-length", "999"), ("transfer-encoding", "chunked")] {
        let rig = start(&response_header_guest(name, value)).await;
        let response = rig.podgate.get("a.test", "/").await;
        assert_eq!(
            (response.status, response.body.as_str()),
            (200, "ok"),
            "{name}: {response:?}"
        );
        assert_eq!(
            response.header("content-length"),
            Some("2"),
            "{name}: the client's framing is the upstream's, not the guest's: {response:?}"
        );
        assert_eq!(
            response.header("transfer-encoding"),
            None,
            "{name}: the guest cannot make the response chunked: {response:?}"
        );
    }
}

#[tokio::test]
async fn http_wasm_rewrites_the_method_and_the_uri() {
    let wat = guest(
        r#"(data (i32.const 0) "DELETE")
           (data (i32.const 8) "/rewritten?a=1")"#,
        r#"(func (export "handle_request") (result i64)
             (call $set_method (i32.const 0) (i32.const 6))
             (call $set_uri (i32.const 8) (i32.const 14))
             (i64.const 1))"#,
    );
    let rig = start(&wat).await;
    let response = rig.podgate.get("a.test", "/original?b=2").await;
    assert_eq!(response.status, 200, "{response:?}");
    assert!(
        rig.upstream
            .last()
            .starts_with("DELETE /rewritten?a=1 HTTP/1.1"),
        "{}",
        rig.upstream.last()
    );
}

#[tokio::test]
async fn http_wasm_reads_the_method_the_uri_the_version_and_the_source() {
    // Answers with `<method> <uri> <version> <source>`.
    let wat = guest(
        "",
        r#"(func (export "handle_request") (result i64)
             (local $at i32)
             (local.set $at (i32.const 1024))
             (local.set $at (i32.add (local.get $at) (call $get_method (local.get $at) (i32.const 16))))
             (i32.store8 (local.get $at) (i32.const 32))
             (local.set $at (i32.add (local.get $at) (i32.const 1)))
             (local.set $at (i32.add (local.get $at) (call $get_uri (local.get $at) (i32.const 64))))
             (i32.store8 (local.get $at) (i32.const 32))
             (local.set $at (i32.add (local.get $at) (i32.const 1)))
             (local.set $at (i32.add (local.get $at) (call $get_protocol_version (local.get $at) (i32.const 16))))
             (i32.store8 (local.get $at) (i32.const 32))
             (local.set $at (i32.add (local.get $at) (i32.const 1)))
             (local.set $at (i32.add (local.get $at) (call $get_source_addr (local.get $at) (i32.const 64))))
             (call $write_body (i32.const 1) (i32.const 1024) (i32.sub (local.get $at) (i32.const 1024)))
             (i64.const 0))"#,
    );
    let rig = start(&wat).await;
    let response = rig.podgate.get("a.test", "/path?q=1").await;
    assert_eq!(response.status, 200, "{response:?}");
    let parts: Vec<&str> = response.body.split(' ').collect();
    assert_eq!(
        &parts[..3],
        ["GET", "/path?q=1", "HTTP/1.1"],
        "{}",
        response.body
    );
    assert!(
        parts[3].starts_with("127.0.0.1:") && parts[3][10..].parse::<u16>().is_ok_and(|p| p > 0),
        "the client's address with its port: {}",
        response.body
    );
}

#[tokio::test]
async fn http_wasm_a_framing_header_a_plugin_sets_on_the_request_never_reaches_the_upstream() {
    let wat = guest(
        r#"(data (i32.const 0) "content-length")
           (data (i32.const 16) "999")
           (data (i32.const 32) "transfer-encoding")
           (data (i32.const 64) "chunked")"#,
        r#"(func (export "handle_request") (result i64)
             (call $set_header_value (i32.const 0) (i32.const 0) (i32.const 14) (i32.const 16) (i32.const 3))
             (call $set_header_value (i32.const 0) (i32.const 32) (i32.const 17) (i32.const 64) (i32.const 7))
             (i64.const 1))"#,
    );
    let rig = start(&wat).await;
    let response = rig.podgate.get("a.test", "/").await;
    assert_eq!(response.status, 200, "{response:?}");
    let head = rig.upstream.last().to_ascii_lowercase();
    assert!(!head.contains("content-length: 999"), "{head}");
    assert!(!head.contains("transfer-encoding"), "{head}");
}

/// Reads the whole request body and writes `new:` and then the body to the request.
fn body_guest() -> String {
    guest(
        r#"(data (i32.const 0) "new:")"#,
        r#"(func (export "handle_request") (result i64)
             (local $n i32)
             ;; the first read of a body not read yet ends this run and asks the host for it
             (local.set $n (i32.wrap_i64 (call $read_body (i32.const 0) (i32.const 1024) (i32.const 4096))))
             (call $write_body (i32.const 0) (i32.const 0) (i32.const 4))
             (call $write_body (i32.const 0) (i32.const 1024) (local.get $n))
             (i64.const 1))"#,
    )
}

fn post(path: &str, body: &str) -> Vec<u8> {
    format!(
        "POST {path} HTTP/1.1\r\nHost: a.test\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[tokio::test]
async fn http_wasm_reads_the_request_body_and_replaces_it() {
    let rig = start(&body_guest()).await;
    let response = rig.podgate.send_raw(&post("/", "hello")).await;
    assert_eq!(response.status, 200, "{response:?}");
    assert_eq!(rig.upstream.bodies(), vec![b"new:hello".to_vec()]);
    let head = rig.upstream.last().to_ascii_lowercase();
    assert!(head.contains("content-length: 9\r\n"), "{head}");
    assert_eq!(head.matches("content-length").count(), 1, "{head}");
}

#[tokio::test]
async fn http_wasm_a_get_can_be_given_a_body() {
    let rig = start(&body_guest()).await;
    let response = rig.podgate.get("a.test", "/").await;
    assert_eq!(response.status, 200, "{response:?}");
    assert_eq!(rig.upstream.bodies(), vec![b"new:".to_vec()]);
}

#[tokio::test]
async fn http_wasm_a_chunked_request_the_plugin_rewrote_reaches_the_upstream_with_a_length() {
    // One guest reads the body and replaces it; the other writes a body without reading the
    // client's, which stays unheld and chunked until the host frames the new one.
    let writes_only = guest(
        r#"(data (i32.const 0) "new:")"#,
        r#"(func (export "handle_request") (result i64)
             (call $write_body (i32.const 0) (i32.const 0) (i32.const 4))
             (i64.const 1))"#,
    );
    for (wat, sent) in [(body_guest(), "new:hello"), (writes_only, "new:")] {
        let rig = start(&wat).await;
        let response = rig
            .podgate
            .send_raw(
                b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nhel\r\n2\r\nlo\r\n0\r\n\r\n",
            )
            .await;
        assert_eq!(response.status, 200, "{sent}: {response:?}");
        let head = rig.upstream.last().to_ascii_lowercase();
        assert!(
            head.contains(&format!("content-length: {}\r\n", sent.len())),
            "the length of the new body, `{sent}`: {head}"
        );
        assert!(
            !head.contains("transfer-encoding"),
            "a Content-Length body is not also chunked: {head}"
        );
        assert_eq!(rig.upstream.bodies(), vec![sent.as_bytes().to_vec()]);
    }
}

#[tokio::test]
async fn http_wasm_a_body_over_64_kib_is_refused_for_a_plugin_that_reads_it() {
    let rig = start(&body_guest()).await;
    let big = "x".repeat(70_000);
    let response = rig.podgate.send_raw(&post("/", &big)).await;
    assert_eq!(response.status, 413, "{response:?}");
    assert!(rig.upstream.heads().is_empty());
}

#[tokio::test]
async fn http_wasm_a_body_over_128_kib_written_by_the_plugin_is_a_500() {
    // Grows the memory to three pages and writes 128 KiB and one byte in one call.
    let wat = guest(
        "",
        r#"(func (export "handle_request") (result i64)
             (drop (memory.grow (i32.const 1)))
             (call $write_body (i32.const 0) (i32.const 0) (i32.const 131073))
             (i64.const 1))"#,
    );
    let rig = start(&wat).await;
    let response = rig.podgate.get("a.test", "/").await;
    assert_eq!(response.status, 500, "{response:?}");
    assert_eq!(response.body, r#"{"error":"internal error"}"#);
    assert!(
        rig.upstream.heads().is_empty(),
        "the request that failed in the guest never reached the upstream"
    );
}

#[tokio::test]
async fn http_wasm_a_plugin_that_never_reads_the_body_streams_it() {
    // 100 KiB through a plugin that does not read it: no hold, no limit.
    let wat = guest(
        "",
        r#"(func (export "handle_request") (result i64) (i64.const 1))"#,
    );
    let rig = start(&wat).await;
    let big = "x".repeat(100_000);
    let response = rig.podgate.send_raw(&post("/", &big)).await;
    assert_eq!(response.status, 200, "{response:?}");
    assert_eq!(rig.upstream.bodies().first().map(Vec::len), Some(100_000));
    // A body a plugin could be given whole (under 64 KiB) is no more charged when it does not
    // ask for it.
    let small = "x".repeat(60_000);
    let response = rig.podgate.send_raw(&post("/", &small)).await;
    assert_eq!(response.status, 200, "{response:?}");
    assert_eq!(rig.upstream.bodies().get(1).map(Vec::len), Some(60_000));
    assert_eq!(
        series(&rig.podgate, "podgate_tenant_buffer_bytes_peak").await,
        INSTANCE_BYTES,
        "only the instance was charged: a body that is not read is not held, so not charged either"
    );
}

#[tokio::test]
async fn http_wasm_running_out_of_fuel_is_a_500_and_the_next_request_is_fine() {
    // Loops forever when the request has a header `x-loop`, else passes.
    let wat = guest(
        r#"(data (i32.const 0) "x-loop")"#,
        r#"(func (export "handle_request") (result i64)
             (if (i64.ne (call $get_header_values (i32.const 0) (i32.const 0) (i32.const 6) (i32.const 64) (i32.const 8)) (i64.const 0))
               (then (loop $forever (br $forever))))
             (i64.const 1))"#,
    );
    let rig = start_with(&wat, json!({}), 100_000).await;
    let stuck = rig
        .podgate
        .get_with_headers("a.test", "/", &[("x-loop", "1")])
        .await;
    assert_eq!(stuck.status, 500, "{stuck:?}");
    assert_eq!(stuck.body, r#"{"error":"internal error"}"#);
    assert!(rig.upstream.heads().is_empty());
    let fine = rig.podgate.get("a.test", "/").await;
    assert_eq!(fine.status, 200, "{fine:?}");
}

#[tokio::test]
async fn http_wasm_a_trapped_instance_gives_its_memory_charge_back() {
    // Spins when the request has `x-loop`, traps on `unreachable` when it has `x-trap`.
    let wat = guest(
        r#"(data (i32.const 0) "x-loop")
           (data (i32.const 16) "x-trap")"#,
        r#"(func (export "handle_request") (result i64)
             (if (i64.ne (call $get_header_values (i32.const 0) (i32.const 0) (i32.const 6) (i32.const 64) (i32.const 8)) (i64.const 0))
               (then (loop $forever (br $forever))))
             (if (i64.ne (call $get_header_values (i32.const 0) (i32.const 16) (i32.const 6) (i32.const 64) (i32.const 8)) (i64.const 0))
               (then unreachable))
             (i64.const 1))"#,
    );
    // A budget for one instance and a little more: a charge that is not given back refuses the
    // next request.
    let rig = start_budgeted(&wat, json!({}), 100_000, Some(INSTANCE_BYTES + 2_000)).await;
    for (header, how) in [
        ("x-loop", "ran out of fuel"),
        ("x-trap", "hit `unreachable`"),
    ] {
        let trapped = rig
            .podgate
            .get_with_headers("a.test", "/", &[(header, "1")])
            .await;
        assert_eq!(trapped.status, 500, "{header}: {trapped:?}");

        // The 500 is written before the run's charge is dropped.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let held = series(&rig.podgate, "podgate_tenant_buffer_bytes").await;
            if held == 0 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the guest {how} and its {held} bytes of instance memory are still charged to the tenant"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let fine = rig.podgate.get("a.test", "/").await;
        assert_eq!(
            fine.status, 200,
            "a budget of exactly one instance admits the request after the guest {how}: {fine:?}"
        );
    }
    assert_eq!(
        series(&rig.podgate, "podgate_tenant_buffer_bytes_peak").await,
        INSTANCE_BYTES,
        "the runs were charged one instance each, never two at once"
    );
}

#[tokio::test]
async fn http_wasm_a_call_the_plugin_may_not_make_is_a_500() {
    // Trailers are never granted: writing one traps. So does `write_body` on a response in
    // `handle_response`, where nothing is buffered.
    let trailer = guest(
        r#"(data (i32.const 0) "x-t")
           (data (i32.const 8) "1")"#,
        r#"(func (export "handle_request") (result i64)
             (call $set_header_value (i32.const 2) (i32.const 0) (i32.const 3) (i32.const 8) (i32.const 1))
             (i64.const 1))"#,
    );
    let rig = start(&trailer).await;
    assert_eq!(rig.podgate.get("a.test", "/").await.status, 500);
    assert!(rig.upstream.heads().is_empty());

    let late = guest(
        r#"(data (i32.const 0) "late")"#,
        r#"(func (export "handle_request") (result i64) (i64.const 1))
           (func (export "handle_response") (param i32 i32)
             (call $write_body (i32.const 1) (i32.const 0) (i32.const 4)))"#,
    );
    let rig = start(&late).await;
    let response = rig.podgate.get("a.test", "/").await;
    assert_eq!(response.status, 500, "{response:?}");
}

#[tokio::test]
async fn http_wasm_enable_features_grants_the_request_buffer_and_nothing_else() {
    // Asks for all three features and answers with the bits it got, as the status.
    let wat = guest(
        "",
        r#"(func (export "handle_request") (result i64)
             (call $set_status_code (i32.add (i32.const 200) (call $enable_features (i32.const 7))))
             (i64.const 0))"#,
    );
    let rig = start(&wat).await;
    let response = rig.podgate.get("a.test", "/").await;
    assert_eq!(
        response.status, 201,
        "only feature_buffer_request (1): {response:?}"
    );
}

#[tokio::test]
async fn http_wasm_a_plugin_is_named_by_the_operator_and_listed_for_the_tenant() {
    let module = module(
        "tenant",
        &guest(
            "",
            r#"(func (export "handle_request") (result i64) (i64.const 1))"#,
        ),
    );
    let file = plugins_file(&module, &["t2"], 1_000_000);
    let podgate = Podgate::start_with_env(&[("HTTP_WASM_PLUGINS_FILE", file.text())]).await;
    let upstream = HeadUpstream::start().await;
    let push = |version: u64, plugin: &str| {
        let guarded = with_middleware(
            app("a", &["a.test"], &[serving("r1", upstream.addr)]),
            "demo",
            "http_wasm",
            json!({"plugin": plugin}),
        );
        let pushed = snapshot(version, &[guarded]);
        let podgate = &podgate;
        async move { podgate.push_snapshot(&pushed).await }
    };
    let foreign = push(1, "demo").await;
    assert_eq!(foreign.status, 422, "{foreign:?}");
    assert_eq!(
        foreign.json()["conflicts"][0]["code"],
        "http_wasm_plugin_forbidden"
    );
    let unknown = push(2, "nobody").await;
    assert_eq!(unknown.status, 422, "{unknown:?}");
    assert_eq!(
        unknown.json()["conflicts"][0]["code"],
        "unknown_http_wasm_plugin"
    );
    let none = Podgate::start().await;
    let without = {
        let guarded = with_middleware(
            app("a", &["a.test"], &[serving("r1", upstream.addr)]),
            "demo",
            "http_wasm",
            json!({"plugin": "demo"}),
        );
        none.push_snapshot(&snapshot(1, &[guarded])).await
    };
    assert_eq!(without.status, 422, "no plugins declared: {without:?}");
    assert_eq!(
        without.json()["conflicts"][0]["code"],
        "unknown_http_wasm_plugin"
    );
}

#[tokio::test]
async fn http_wasm_refuses_a_config_that_is_not_one() {
    let wat = guest(
        "",
        r#"(func (export "handle_request") (result i64) (i64.const 1))"#,
    );
    let module = module("config", &wat);
    let file = plugins_file(&module, &["t1"], 1_000_000);
    let podgate = Podgate::start_with_env(&[("HTTP_WASM_PLUGINS_FILE", file.text())]).await;
    let upstream = HeadUpstream::start().await;
    let push = |config: Value| {
        let guarded = with_middleware(
            app("a", &["a.test"], &[serving("r1", upstream.addr)]),
            "demo",
            "http_wasm",
            config,
        );
        let pushed = snapshot(1, &[guarded]);
        let podgate = &podgate;
        async move { podgate.push_snapshot(&pushed).await }
    };
    for bad in [
        json!({"plugin": "demo", "extra": 1}),
        json!({"plugin": "Bad Name"}),
        json!({"plugin": ""}),
        json!({"plugin": "demo", "config": {"big": "x".repeat(17 * 1024)}}),
        json!({}),
    ] {
        let response = push(bad.clone()).await;
        assert_eq!(response.status, 422, "{bad}: {response:?}");
        assert_eq!(
            response.json()["conflicts"][0]["code"],
            "invalid_middleware",
            "{bad}"
        );
    }
    assert_eq!(
        push(json!({"plugin": "demo", "config": null})).await.status,
        200
    );
}

/// Runs `podgate` with `env`; it must stop by itself. Returns whether it failed, and stderr.
fn startup_failure(dir: &Path, env: &[(&str, &str)]) -> (bool, String) {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let admin = dir.join(format!(
        "admin-{}.sock",
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let mut child = Command::new(env!("CARGO_BIN_EXE_podgate"))
        .env_remove("ENTRY_POINTS")
        .env("PROXY_ADDR", "127.0.0.1:0")
        .env("ADMIN_SOCKET", &admin)
        .env("RUST_LOG", "warn")
        .envs(env.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn podgate");
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll podgate") {
            break Some(status);
        }
        if Instant::now() > deadline {
            drop(child.kill());
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        std::io::Read::read_to_string(&mut pipe, &mut stderr).expect("stderr");
    }
    drop(child.wait());
    (status.is_some_and(|status| !status.success()), stderr)
}

#[test]
fn http_wasm_a_module_that_cannot_load_stops_startup() {
    let dir =
        std::env::temp_dir().join(format!("podgate-http-wasm-startup-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let unknown = module(
        "unknown-import",
        r#"(module
          (import "http_handler" "get_remote_secret" (func))
          (memory (export "memory") 1)
          (func (export "handle_request") (result i64) (i64.const 1)))"#,
    );
    let garbage = Scratch::write("garbage", "wasm", b"this is not a module");
    let no_export = module("no-export", r#"(module (memory (export "memory") 1))"#);
    let socket = module(
        "socket",
        r#"(module
          (import "wasi_snapshot_preview1" "sock_accept" (func (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "handle_request") (result i64) (i64.const 1)))"#,
    );
    let entry =
        |module: &Scratch| json!({"demo": {"path": module.text(), "tenants": ["t1"]}}).to_string();
    let cases = [
        ("not json".to_owned(), "HTTP_WASM_PLUGINS_FILE"),
        (entry(&unknown), "get_remote_secret"),
        (entry(&socket), "sock_accept"),
        (entry(&garbage), "not a valid module"),
        (entry(&no_export), "handle_request"),
        (
            r#"{"demo": {"path": "/nonexistent/p.wasm", "tenants": ["t1"]}}"#.to_owned(),
            "/nonexistent/p.wasm",
        ),
        (
            r#"{"demo": {"path": "/x", "tenants": ["t1"], "fuel": 0}}"#.to_owned(),
            "fuel",
        ),
    ];
    for (text, needle) in cases {
        let file = Scratch::write("startup", "json", text.as_bytes());
        let (failed, stderr) = startup_failure(&dir, &[("HTTP_WASM_PLUGINS_FILE", file.text())]);
        assert!(failed, "{text}: podgate started");
        assert!(stderr.contains(needle), "{text}: {stderr}");
        assert!(
            stderr.contains("demo") || needle == "HTTP_WASM_PLUGINS_FILE",
            "{stderr}"
        );
    }
}

#[tokio::test]
async fn http_wasm_a_plan_lists_a_plugin_that_goes_away_or_changes() {
    let wat = guest(
        "",
        r#"(func (export "handle_request") (result i64) (i64.const 1))"#,
    );
    let rig = start(&wat).await;
    let upstream = rig.upstream.addr;
    let guarded = |config: Value| {
        snapshot(
            2,
            &[with_middleware(
                app("a", &["a.test"], &[serving("r1", upstream)]),
                "demo",
                "http_wasm",
                json!({"plugin": "demo", "config": config}),
            )],
        )
    };
    let plan = |pushed: Value| {
        let podgate = &rig.podgate;
        async move {
            let response = podgate.admin_post("/v1/snapshot/plan", &pushed).await;
            assert_eq!(response.status, 200, "{}", response.body);
            response.json()["posture_changes"].clone()
        }
    };
    assert_eq!(plan(guarded(json!({}))).await, json!([]), "the same plugin");
    assert_eq!(
        plan(guarded(json!({"changed": true}))).await,
        json!([{"host": "a.test", "app": "a", "kind": "http_wasm_changed"}])
    );
    let removed = snapshot(2, &[app("a", &["a.test"], &[serving("r1", upstream)])]);
    assert_eq!(
        plan(removed).await,
        json!([{"host": "a.test", "app": "a", "kind": "http_wasm_removed"}])
    );
}

#[tokio::test]
async fn http_wasm_overview_shows_the_plugin_name_and_never_its_config() {
    let wat = guest(
        "",
        r#"(func (export "handle_request") (result i64) (i64.const 1))"#,
    );
    let rig = start_with(&wat, json!({"token": "s3cr3t-planted-9f1"}), 50_000_000).await;
    let body = rig.podgate.admin_get("/v1/overview?limit=500").await.body;
    assert!(body.contains("http_wasm"), "{body}");
    assert!(body.contains(r#""plugin":"demo""#), "{body}");
    assert!(!body.contains("s3cr3t-planted-9f1"), "{body}");
    assert!(
        !body.contains(".wasm"),
        "the module's path is the operator's: {body}"
    );
}

#[tokio::test]
async fn http_wasm_handle_response_runs_with_is_error_when_the_upstream_fails() {
    // The guest logs when `handle_response` is told the request failed. The upstream refuses the
    // connection, so no response head ever reaches the plugin.
    let wat = guest(
        r#"(data (i32.const 0) "handle_response saw is_error=1")"#,
        r#"(func (export "handle_request") (result i64) (i64.const 1))
           (func (export "handle_response") (param i32 i32)
             (if (i32.eq (local.get 1) (i32.const 1))
               (then (call $log (i32.const 1) (i32.const 0) (i32.const 30)))))"#,
    );
    let module = module("is-error", &wat);
    let file = plugins_file(&module, &["t1"], 50_000_000);
    let podgate = Podgate::start_logged(&[("HTTP_WASM_PLUGINS_FILE", file.text())]).await;
    let refused = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.local_addr().expect("addr")
    };
    let guarded = with_middleware(
        app("a", &["a.test"], &[serving("r1", refused)]),
        "demo",
        "http_wasm",
        json!({"plugin": "demo"}),
    );
    let response = podgate.push_snapshot(&snapshot(1, &[guarded])).await;
    assert_eq!(response.status, 200, "{response:?}");
    let failed = podgate.get("a.test", "/").await;
    assert_eq!(failed.status, 502, "{failed:?}");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !podgate.log().contains("handle_response saw is_error=1") {
        assert!(
            Instant::now() < deadline,
            "handle_response never ran with is_error = 1:\n{}",
            podgate.log()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// An upstream that reads each request and answers it only once [`Self::release`] is called.
struct HeldUpstream {
    addr: std::net::SocketAddr,
    arrived: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    release: tokio::sync::watch::Sender<bool>,
}

impl HeldUpstream {
    async fn start() -> Self {
        use std::sync::Arc;
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let arrived = Arc::new(AtomicUsize::new(0));
        let (release, hold) = tokio::sync::watch::channel(false);
        let counted = Arc::clone(&arrived);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (counted, mut hold) = (Arc::clone(&counted), hold.clone());
                tokio::spawn(async move {
                    let mut seen = Vec::new();
                    let mut chunk = [0_u8; 4096];
                    let head_end = loop {
                        if let Some(at) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                            break at + 4;
                        }
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => seen.extend_from_slice(&chunk[..read]),
                        }
                    };
                    let head = String::from_utf8_lossy(&seen[..head_end]).to_ascii_lowercase();
                    let length: usize = head
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:")?.trim().parse().ok())
                        .unwrap_or(0);
                    while seen.len() < head_end + length {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => seen.extend_from_slice(&chunk[..read]),
                        }
                    }
                    counted.fetch_add(1, Ordering::SeqCst);
                    if hold.wait_for(|released| *released).await.is_err() {
                        return;
                    }
                    drop(
                        stream
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                            )
                            .await,
                    );
                });
            }
        });
        Self {
            addr,
            arrived,
            release,
        }
    }
}

#[tokio::test]
async fn http_wasm_an_instance_that_read_the_body_and_waits_for_the_response_stays_charged() {
    // Reads the body (which stops the first run and starts it again), keeps its instance for
    // `handle_response`. The tenant's buffer budget holds one such instance and not two: the one
    // that waits for its response is paid for while the upstream is slow.
    let wat = guest(
        "",
        r#"(func (export "handle_request") (result i64)
             (drop (call $read_body (i32.const 0) (i32.const 1024) (i32.const 4096)))
             (i64.const 1))
           (func (export "handle_response") (param i32 i32))"#,
    );
    let module = module("charged", &wat);
    let file = plugins_file(&module, &["t1"], 50_000_000);
    let podgate = Podgate::start_with_env(&[("HTTP_WASM_PLUGINS_FILE", file.text())]).await;
    let upstream = HeldUpstream::start().await;
    let guarded = with_middleware(
        app("a", &["a.test"], &[serving("r1", upstream.addr)]),
        "demo",
        "http_wasm",
        json!({"plugin": "demo"}),
    );
    // The plugin's `max_memory_bytes` is 524288, plus room for a small body and not for a second
    // instance.
    let mut pushed = snapshot(1, &[guarded]);
    pushed["tenants"][0]["budget"]["max_buffer_bytes"] = json!(524_288 + 2_000);
    let response = podgate.push_snapshot(&pushed).await;
    assert_eq!(response.status, 200, "{response:?}");

    let request = post("/", "hello");
    let (first, second) = tokio::join!(podgate.send_raw(&request), async {
        let deadline = Instant::now() + Duration::from_secs(10);
        while upstream.arrived.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < deadline, "the first request never arrived");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let second = tokio::time::timeout(Duration::from_secs(5), podgate.send_raw(&request)).await;
        let _ = upstream.release.send(true);
        second
    });
    assert_eq!(first.status, 200, "{first:?}");
    let second = second.expect("the second request was refused, not held at the upstream");
    assert_eq!(second.status, 503, "{second:?}");

    let third = podgate.send_raw(&post("/", "hello")).await;
    assert_eq!(
        third.status, 200,
        "the charge ends with the response: {third:?}"
    );
}
