//! The `ai_gateway` middleware end to end on the real binary, against a fake model that records
//! the path, headers and body it gets: what each provider is sent, that the client's own key
//! never leaves podgate, the model rules, the operator's credentials a tenant may name, the order
//! with `ai_token_limit`, and the GenAI attributes of the trace span. The body edit, the
//! configuration and the posture are unit-tested in `src/middleware/ai_gateway.rs`.

#![allow(clippy::needless_pass_by_value)]

use crate::common;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::otlp::Collector;
use common::valkey::{self, Valkey};
use common::{Podgate, Response, app, middleware, serving, snapshot, with_chain};
use podgate::observe::tracing::proto::{ExportTraceServiceRequest, OtlpSpan, any_value};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ANSWER: &str = r#"{"id":"c1","model":"served-model-1","choices":[{"message":{"role":"assistant","content":"hi"}}],"usage":{"prompt_tokens":11,"completion_tokens":31,"total_tokens":42}}"#;

// ---------------------------------------------------------------------------------------
// The fake model
// ---------------------------------------------------------------------------------------

#[derive(Clone)]
struct Seen {
    head: String,
    body: Vec<u8>,
}

impl Seen {
    fn path(&self) -> &str {
        self.head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .unwrap_or_default()
    }

    fn header(&self, name: &str) -> Option<String> {
        self.head.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("the model got a JSON body")
    }
}

struct Model {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Model {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(serve(stream, Arc::clone(&log)));
            }
        });
        Self { addr, seen }
    }

    fn calls(&self) -> Vec<Seen> {
        self.seen.lock().expect("lock").clone()
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

async fn serve(mut stream: TcpStream, log: Arc<Mutex<Vec<Seen>>>) {
    let mut raw = Vec::new();
    let mut chunk = [0_u8; 4096];
    let head_end = loop {
        if let Some(at) = find(&raw, b"\r\n\r\n") {
            break at + 4;
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(read) => raw.extend_from_slice(&chunk[..read]),
        }
    };
    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let length: usize = head
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().ok())?
        })
        .unwrap_or(0);
    while raw.len() < head_end + length {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(read) => raw.extend_from_slice(&chunk[..read]),
        }
    }
    log.lock().expect("lock").push(Seen {
        head,
        body: raw[head_end..head_end + length].to_vec(),
    });
    let reply = format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ANSWER}",
        ANSWER.len()
    );
    drop(stream.write_all(reply.as_bytes()).await);
}

// ---------------------------------------------------------------------------------------
// Rigs
// ---------------------------------------------------------------------------------------

/// A scratch directory of its own, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "podgate-ai-gateway-{name}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("directory");
        Self(path)
    }

    fn file(&self, name: &str, content: &str) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, content).expect("write");
        path.to_str().expect("utf-8").to_owned()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

/// The operator's credentials: `prod` (key `sk-prod-key`) and `other`, for tenant `t2` only.
fn credentials(dir: &Dir) -> String {
    let prod = dir.file("prod.key", "sk-prod-key\n");
    let other = dir.file("other.key", "sk-other-key");
    dir.file(
        "credentials.json",
        &json!({
            "prod": {"key_file": prod, "tenants": ["t1"]},
            "other": {"key_file": other, "tenants": ["t2"]},
        })
        .to_string(),
    )
}

fn route(model: SocketAddr, stages: &[Value]) -> Value {
    with_chain(app("a", &["a.test"], &[serving("r1", model)]), stages)
}

fn gateway(config: Value) -> Value {
    middleware("llm", "ai_gateway", config)
}

async fn start(stages: &[Value]) -> (Podgate, Model, Dir) {
    let dir = Dir::new("rig");
    let file = credentials(&dir);
    let podgate = Podgate::start_with_env(&[("AI_CREDENTIALS_FILE", &file)]).await;
    let model = Model::start().await;
    let response = podgate
        .push_snapshot(&snapshot(1, &[route(model.addr, stages)]))
        .await;
    assert_eq!(response.status, 200, "{response:?}");
    (podgate, model, dir)
}

fn chat(body: &str) -> Vec<u8> {
    chat_to("/v1/chat/completions", body)
}

fn chat_to(path: &str, body: &str) -> Vec<u8> {
    format!(
        "POST {path} HTTP/1.1\r\nHost: a.test\r\nAuthorization: Bearer client-own-secret\r\napi-key: client-api-key\r\nx-api-key: client-x-key\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

async fn send(podgate: &Podgate, request: Vec<u8>) -> Response {
    podgate.send_raw(&request).await
}

// ---------------------------------------------------------------------------------------
// Providers
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn ai_gateway_openai_sets_the_path_the_key_and_the_model() {
    let (podgate, model, _dir) = start(&[gateway(
        json!({"provider": "openai", "credential": "prod", "model": "gpt-4o"}),
    )])
    .await;
    let body = r#"{ "model" : "whatever-the-client-sent", "messages":[{"role":"user","content":"model"}], "temperature": 1.0e0 }"#;
    let answer = send(&podgate, chat(body)).await;
    assert_eq!(answer.status, 200, "{answer:?}");
    assert_eq!(answer.body, ANSWER);

    let seen = &model.calls()[0];
    assert_eq!(seen.path(), "/v1/chat/completions");
    assert_eq!(
        seen.header("authorization").as_deref(),
        Some("Bearer sk-prod-key")
    );
    assert_eq!(seen.header("api-key"), None, "the client's own key is gone");
    assert_eq!(seen.header("x-api-key"), None);
    assert_eq!(seen.header("accept-encoding").as_deref(), Some("identity"));
    assert!(
        !seen.head.contains("client-own-secret") && !seen.head.contains("client-api-key"),
        "{}",
        seen.head
    );
    assert_eq!(
        String::from_utf8_lossy(&seen.body),
        r#"{ "model" : "gpt-4o", "messages":[{"role":"user","content":"model"}], "temperature": 1.0e0 }"#,
        "only the model value changed"
    );
    assert_eq!(
        seen.header("content-length"),
        Some(seen.body.len().to_string()),
        "the length follows the edit"
    );
}

#[tokio::test]
async fn ai_gateway_adds_a_model_the_client_left_out_and_fixes_the_length() {
    let (podgate, model, _dir) = start(&[gateway(
        json!({"provider": "mistral", "credential": "prod", "model": "mistral-large-latest"}),
    )])
    .await;
    let answer = send(&podgate, chat(r#"{"messages":[]}"#)).await;
    assert_eq!(answer.status, 200, "{answer:?}");
    let seen = &model.calls()[0];
    assert_eq!(
        String::from_utf8_lossy(&seen.body),
        r#"{"model":"mistral-large-latest","messages":[]}"#
    );
    assert_eq!(
        seen.header("content-length"),
        Some(seen.body.len().to_string())
    );
}

#[tokio::test]
async fn ai_gateway_azure_openai_names_the_deployment_and_uses_api_key() {
    let (podgate, model, _dir) = start(&[gateway(json!({
        "provider": "azure_openai", "credential": "prod", "model": "gpt-4o",
        "azure": {"deployment": "gpt4-prod", "api_version": "2024-10-21"},
    }))])
    .await;
    let answer = send(&podgate, chat(r#"{"messages":[]}"#)).await;
    assert_eq!(answer.status, 200, "{answer:?}");
    let seen = &model.calls()[0];
    assert_eq!(
        seen.path(),
        "/openai/deployments/gpt4-prod/chat/completions?api-version=2024-10-21"
    );
    assert_eq!(seen.header("api-key").as_deref(), Some("sk-prod-key"));
    assert_eq!(seen.header("authorization"), None);
    assert_eq!(seen.header("x-api-key"), None);
}

#[tokio::test]
async fn ai_gateway_ollama_sends_no_key_at_all() {
    let (podgate, model, _dir) =
        start(&[gateway(json!({"provider": "ollama", "model": "llama3"}))]).await;
    let answer = send(&podgate, chat(r#"{"model":"x","messages":[]}"#)).await;
    assert_eq!(answer.status, 200, "{answer:?}");
    let seen = &model.calls()[0];
    assert_eq!(seen.path(), "/v1/chat/completions");
    for name in ["authorization", "api-key", "x-api-key"] {
        assert_eq!(seen.header(name), None, "{name}");
    }
    assert_eq!(seen.json()["model"], "llama3");
}

#[tokio::test]
async fn ai_gateway_other_providers_use_their_own_paths() {
    for (provider, path) in [
        ("gemini", "/v1beta/openai/chat/completions"),
        ("bedrock", "/openai/v1/chat/completions"),
        ("anthropic", "/v1/chat/completions"),
    ] {
        let (podgate, model, _dir) = start(&[gateway(
            json!({"provider": provider, "credential": "prod", "model": "m"}),
        )])
        .await;
        assert_eq!(send(&podgate, chat(r#"{"messages":[]}"#)).await.status, 200);
        let seen = &model.calls()[0];
        assert_eq!(seen.path(), path, "{provider}");
        assert_eq!(
            seen.header("authorization").as_deref(),
            Some("Bearer sk-prod-key"),
            "{provider}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// What is served, and which model
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn ai_gateway_serves_only_the_chat_completions_post() {
    let (podgate, model, _dir) = start(&[gateway(
        json!({"provider": "openai", "credential": "prod", "model": "gpt-4o"}),
    )])
    .await;
    for request in [
        chat_to("/v1/embeddings", r#"{"input":"x"}"#),
        chat_to("/v1/chat/completions/extra", r#"{"messages":[]}"#),
        chat_to("/", r#"{}"#),
    ] {
        let answer = send(&podgate, request).await;
        assert_eq!(answer.status, 404, "{answer:?}");
        assert_eq!(answer.body, r#"{"error":"not found"}"#);
    }
    let get = podgate.get("a.test", "/v1/chat/completions").await;
    assert_eq!(get.status, 404, "{get:?}");
    assert!(
        model.calls().is_empty(),
        "nothing else reaches the provider"
    );
}

#[tokio::test]
async fn ai_gateway_a_model_override_is_refused_unless_allowed() {
    let (podgate, model, _dir) = start(&[gateway(json!({
        "provider": "openai", "credential": "prod", "model": "gpt-4o",
        "allow_model_override": true, "allowed_models": ["gpt-4o", "gpt-4o-mini"],
    }))])
    .await;
    let allowed = send(&podgate, chat(r#"{"model":"gpt-4o-mini","messages":[]}"#)).await;
    assert_eq!(allowed.status, 200, "{allowed:?}");
    assert_eq!(model.calls()[0].json()["model"], "gpt-4o-mini");

    let refused = send(&podgate, chat(r#"{"model":"o3-pro","messages":[]}"#)).await;
    assert_eq!(refused.status, 400, "{refused:?}");
    assert_eq!(refused.body, r#"{"error":"model not allowed"}"#);
    assert_eq!(
        model.calls().len(),
        1,
        "a refused model never reaches the provider"
    );

    let none = send(&podgate, chat(r#"{"messages":[]}"#)).await;
    assert_eq!(none.status, 200, "no model asked: the configured one");
    assert_eq!(model.calls()[1].json()["model"], "gpt-4o");
}

#[tokio::test]
async fn ai_gateway_an_allowed_model_matches_the_whole_name_not_a_prefix() {
    let (podgate, model, _dir) = start(&[gateway(json!({
        "provider": "openai", "credential": "prod", "model": "gpt-4o",
        "allow_model_override": true, "allowed_models": ["gpt-4o"],
    }))])
    .await;
    let refused = send(&podgate, chat(r#"{"model":"gpt-4o-x","messages":[]}"#)).await;
    assert_eq!(refused.status, 400, "gpt-4o-x is not gpt-4o: {refused:?}");
    assert_eq!(refused.body, r#"{"error":"model not allowed"}"#);
    assert!(
        model.calls().is_empty(),
        "a refused model never reaches the provider"
    );

    let allowed = send(&podgate, chat(r#"{"model":"gpt-4o","messages":[]}"#)).await;
    assert_eq!(allowed.status, 200, "{allowed:?}");
}

#[tokio::test]
async fn ai_gateway_a_pinned_model_replaces_the_clients_choice() {
    let (podgate, model, _dir) = start(&[gateway(
        json!({"provider": "openai", "credential": "prod", "model": "gpt-4o"}),
    )])
    .await;
    assert_eq!(
        send(&podgate, chat(r#"{"model":"o3-pro","messages":[]}"#))
            .await
            .status,
        200
    );
    assert_eq!(model.calls()[0].json()["model"], "gpt-4o");
}

#[tokio::test]
async fn ai_gateway_a_repeated_model_or_a_body_that_is_not_an_object_is_a_bad_request() {
    let (podgate, model, _dir) = start(&[gateway(
        json!({"provider": "openai", "credential": "prod", "model": "gpt-4o"}),
    )])
    .await;
    for body in [
        r#"{"model":"a","model":"b","messages":[]}"#,
        r#"[{"model":"a"}]"#,
        r#"{"model":"a""#,
    ] {
        let answer = send(&podgate, chat(body)).await;
        assert_eq!(answer.status, 400, "{body}: {answer:?}");
        assert_eq!(answer.body, r#"{"error":"bad request"}"#, "{body}");
    }
    let big = format!(r#"{{"messages":[{{"content":"{}"}}]}}"#, "x".repeat(70_000));
    assert_eq!(send(&podgate, chat(&big)).await.status, 413);
    assert!(model.calls().is_empty());
}

// ---------------------------------------------------------------------------------------
// The operator's credentials
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn ai_gateway_a_credential_is_named_by_the_operator_and_listed_for_the_tenant() {
    let dir = Dir::new("credentials");
    let file = credentials(&dir);
    let podgate = Podgate::start_with_env(&[("AI_CREDENTIALS_FILE", &file)]).await;
    let model = Model::start().await;
    let push = |version: u64, credential: &str| {
        let stage = gateway(json!({"provider": "openai", "credential": credential, "model": "m"}));
        let pushed = snapshot(version, &[route(model.addr, &[stage])]);
        let podgate = &podgate;
        async move { podgate.push_snapshot(&pushed).await }
    };
    let foreign = push(1, "other").await;
    assert_eq!(foreign.status, 422, "{foreign:?}");
    assert_eq!(
        foreign.json()["conflicts"][0]["code"],
        "ai_credential_forbidden"
    );
    let unknown = push(2, "nobody").await;
    assert_eq!(unknown.status, 422, "{unknown:?}");
    assert_eq!(
        unknown.json()["conflicts"][0]["code"],
        "unknown_ai_credential"
    );
    assert_eq!(push(3, "prod").await.status, 200);
    assert!(
        !foreign.body.contains("sk-other-key") && !unknown.body.contains("sk-prod-key"),
        "a refusal never carries a key"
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
fn ai_gateway_bad_credentials_file_stops_startup_without_showing_a_key() {
    let dir = Dir::new("startup");
    let empty = dir.file("empty.key", "\n");
    let good = dir.file("good.key", "sk-visible-nowhere");
    let cases = [
        ("not json".to_owned(), "AI_CREDENTIALS_FILE"),
        (
            format!(r#"{{"a": {{"key_file": {good:?}, "tenants": ["t1"], "key": "inline"}}}}"#),
            "key",
        ),
        (
            format!(r#"{{"Bad": {{"key_file": {good:?}, "tenants": ["t1"]}}}}"#),
            "Bad",
        ),
        (
            format!(r#"{{"a": {{"key_file": {good:?}, "tenants": []}}}}"#),
            "tenants",
        ),
        (
            r#"{"a": {"key_file": "/nonexistent/key", "tenants": ["t1"]}}"#.to_owned(),
            "/nonexistent/key",
        ),
        (
            format!(r#"{{"a": {{"key_file": {empty:?}, "tenants": ["t1"]}}}}"#),
            "key_file",
        ),
    ];
    for (contents, wanted) in cases {
        let file = dir.file("bad.json", &contents);
        let (failed, stderr) = startup_failure(&dir.0, &[("AI_CREDENTIALS_FILE", &file)]);
        assert!(failed, "{contents}: podgate did not stop:\n{stderr}");
        assert!(
            stderr.contains("AI_CREDENTIALS_FILE") && stderr.contains(wanted),
            "{contents}: expected AI_CREDENTIALS_FILE and {wanted:?} in:\n{stderr}"
        );
        assert!(!stderr.contains("sk-visible-nowhere"), "{stderr}");
    }
}

// ---------------------------------------------------------------------------------------
// With ai_token_limit, and the trace
// ---------------------------------------------------------------------------------------

fn limit() -> Value {
    middleware(
        "tokens",
        "ai_token_limit",
        json!({
            "limits": [{"limit": 100_000, "period": "day"}],
            "source": {"header": "x-api-key"},
            "store": "main", "on_store_error": "deny",
        }),
    )
}

async fn start_limited(
    stages: &[Value],
    extra_env: &[(String, String)],
) -> (Podgate, Model, Dir, Valkey) {
    let dir = Dir::new("limited");
    let file = credentials(&dir);
    let valkey = Valkey::start().await;
    let stores = valkey::stores_file(&dir.0, &json!({"main": valkey::entry(valkey.addr())}));
    let mut env: Vec<(String, String)> = vec![
        ("AI_CREDENTIALS_FILE".into(), file),
        (
            "RATE_LIMIT_STORES_FILE".into(),
            stores.to_str().expect("utf-8").to_owned(),
        ),
    ];
    env.extend_from_slice(extra_env);
    let borrowed: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let podgate = Podgate::start_with_env(&borrowed).await;
    let model = Model::start().await;
    let mut pushed = snapshot(1, &[route(model.addr, stages)]);
    if !extra_env.is_empty() {
        pushed["observability"] = json!({"tracing": {}});
    }
    let response = podgate.push_snapshot(&pushed).await;
    assert_eq!(response.status, 200, "{response:?}");
    (podgate, model, dir, valkey)
}

fn the_gateway() -> Value {
    gateway(json!({"provider": "openai", "credential": "prod", "model": "gpt-4o"}))
}

#[tokio::test]
async fn ai_gateway_after_a_token_limit_the_provider_sees_both_edits() {
    let (podgate, model, _dir, _valkey) = start_limited(&[limit(), the_gateway()], &[]).await;
    let answer = send(
        &podgate,
        chat(
            r#"{"model":"client-model","stream":true,"messages":[{"role":"user","content":"hi"}]}"#,
        ),
    )
    .await;
    assert_eq!(answer.status, 200, "{answer:?}");
    let seen = &model.calls()[0];
    let body = seen.json();
    assert_eq!(body["model"], "gpt-4o", "the gateway's edit");
    assert_eq!(
        body["stream_options"]["include_usage"],
        true,
        "the token limit's edit: {}",
        String::from_utf8_lossy(&seen.body)
    );
    assert_eq!(
        seen.header("content-length"),
        Some(seen.body.len().to_string()),
        "the length follows both edits"
    );
}

#[tokio::test]
async fn ai_gateway_before_a_token_limit_is_refused_at_compile() {
    let dir = Dir::new("order");
    let file = credentials(&dir);
    let valkey = Valkey::start().await;
    let stores = valkey::stores_file(&dir.0, &json!({"main": valkey::entry(valkey.addr())}));
    let podgate = Podgate::start_with_env(&[
        ("AI_CREDENTIALS_FILE", &file),
        ("RATE_LIMIT_STORES_FILE", stores.to_str().expect("utf-8")),
    ])
    .await;
    let model = Model::start().await;
    let refused = podgate
        .push_snapshot(&snapshot(
            1,
            &[route(model.addr, &[the_gateway(), limit()])],
        ))
        .await;
    assert_eq!(refused.status, 422, "{refused:?}");
    assert_eq!(refused.json()["conflicts"][0]["code"], "invalid_middleware");
    assert!(
        refused.body.contains("ai_token_limit"),
        "the message names the other stage: {}",
        refused.body
    );
    let twice = podgate
        .push_snapshot(&snapshot(
            2,
            &[route(
                model.addr,
                &[
                    the_gateway(),
                    middleware(
                        "second",
                        "ai_gateway",
                        json!({"provider": "ollama", "model": "m"}),
                    ),
                ],
            )],
        ))
        .await;
    assert_eq!(twice.status, 422, "one chain, one provider: {twice:?}");
}

fn spans(collector: &Collector) -> Vec<OtlpSpan> {
    collector
        .received()
        .iter()
        .filter(|received| received.path == "/v1/traces")
        .flat_map(|received| {
            received
                .decode::<ExportTraceServiceRequest>()
                .resource_spans
        })
        .flat_map(|resource| resource.scope_spans)
        .flat_map(|scope| scope.spans)
        .collect()
}

fn attribute(span: &OtlpSpan, key: &str) -> Option<any_value::Value> {
    span.attributes
        .iter()
        .find(|attribute| attribute.key == key)
        .and_then(|attribute| attribute.value.clone()?.value)
}

#[tokio::test]
async fn ai_gateway_the_trace_span_carries_the_genai_attributes() {
    let collector = Collector::http().await;
    let (podgate, _model, _dir, _valkey) =
        start_limited(&[limit(), the_gateway()], &collector.env()).await;
    let answer = send(
        &podgate,
        chat(r#"{"model":"client-model","messages":[{"role":"user","content":"hi"}]}"#),
    )
    .await;
    assert_eq!(answer.status, 200, "{answer:?}");

    let deadline = Instant::now() + Duration::from_secs(15);
    let server = loop {
        let found = spans(&collector)
            .into_iter()
            .find(|span| attribute(span, "gen_ai.request.model").is_some());
        if let Some(span) = found {
            break span;
        }
        assert!(Instant::now() < deadline, "no span with GenAI attributes");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let text = |key: &str| match attribute(&server, key) {
        Some(any_value::Value::String(text)) => Some(text),
        _ => None,
    };
    let int = |key: &str| match attribute(&server, key) {
        Some(any_value::Value::Int(number)) => Some(number),
        _ => None,
    };
    assert_eq!(text("gen_ai.system").as_deref(), Some("openai"));
    assert_eq!(
        text("gen_ai.request.model").as_deref(),
        Some("gpt-4o"),
        "the model asked for is the gateway's, not the client's"
    );
    assert_eq!(
        text("gen_ai.response.model").as_deref(),
        Some("served-model-1")
    );
    assert_eq!(int("gen_ai.usage.input_tokens"), Some(11));
    assert_eq!(int("gen_ai.usage.output_tokens"), Some(31));
}
