//! The `api_key` middleware end to end: which keys get through, the exact answer of a refusal, and
//! what the upstream sees of the key and the identity. The pure rules (config checks, where a key
//! is read from, the query rewrite, posture) are unit-tested in `src/middleware/api_key.rs`.

use crate::common;

use aws_lc_rs::digest::{SHA256, digest};
use common::heads::HeadUpstream;
use common::{Podgate, app, serving, snapshot, with_middleware};
use serde_json::{Value, json};

fn sha256_hex(key: &str) -> String {
    digest(&SHA256, key.as_bytes())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn keys() -> Value {
    json!([
        {"id": "ci-bot", "sha256": sha256_hex("alpha-key"), "claims": {"scope": "deploy"}},
        {"id": "ops", "sha256": sha256_hex("beta-key")},
    ])
}

async fn start(config: Value) -> (Podgate, HeadUpstream) {
    let upstream = HeadUpstream::start().await;
    let podgate = Podgate::start().await;
    let a = with_middleware(
        app("a", &["a.test"], &[serving("r1", upstream.addr)]),
        "keys",
        "api_key",
        config,
    );
    let response = podgate.push_snapshot(&snapshot(1, &[a])).await;
    assert_eq!(response.status, 200, "{response:?}");
    (podgate, upstream)
}

#[tokio::test]
async fn api_key_valid_unknown_and_missing_keys() {
    let (podgate, upstream) = start(json!({
        "key_source": {"header": "x-api-key"}, "keys": keys(),
    }))
    .await;

    let good = podgate
        .get_with_headers("a.test", "/", &[("x-api-key", "alpha-key")])
        .await;
    assert_eq!(good.status, 200, "{good:?}");
    assert_eq!(good.body, "ok");
    let other = podgate
        .get_with_headers("a.test", "/", &[("x-api-key", "beta-key")])
        .await;
    assert_eq!(other.status, 200, "{other:?}");

    for headers in [
        &[("x-api-key", "wrong")][..],
        &[("x-api-key", "alpha-ke")][..],
        &[("x-api-key", "ALPHA-KEY")][..],
        &[][..],
    ] {
        let refused = podgate.get_with_headers("a.test", "/", headers).await;
        assert_eq!(refused.status, 401, "{headers:?}: {refused:?}");
        assert_eq!(refused.body, r#"{"error":"unauthorized"}"#);
        assert_eq!(
            refused.header("www-authenticate"),
            Some("ApiKey realm=\"podgate\"")
        );
        assert_eq!(refused.header("cache-control"), Some("no-store"));
    }
    assert_eq!(
        upstream.heads().len(),
        2,
        "only the two good requests got through"
    );
}

#[tokio::test]
async fn api_key_is_removed_and_the_id_is_forwarded_over_a_forged_one() {
    let (podgate, upstream) = start(json!({
        "key_source": {"header": "x-api-key"}, "keys": keys(),
        "forward_id_header": "x-api-key-id",
    }))
    .await;

    let response = podgate
        .get_with_headers(
            "a.test",
            "/",
            &[("x-api-key", "alpha-key"), ("x-api-key-id", "ops")],
        )
        .await;
    assert_eq!(response.status, 200, "{response:?}");
    let head = upstream.last().to_ascii_lowercase();
    assert!(
        !head.contains("x-api-key:") && !head.contains("alpha-key"),
        "{head}"
    );
    assert!(
        head.contains("x-api-key-id: ci-bot"),
        "the key's id, not the forged one: {head}"
    );
    assert!(!head.contains("x-api-key-id: ops"), "{head}");

    let refused = podgate
        .get_with_headers(
            "a.test",
            "/",
            &[("x-api-key", "nope"), ("x-api-key-id", "ops")],
        )
        .await;
    assert_eq!(refused.status, 401, "{refused:?}");
    assert_eq!(upstream.heads().len(), 1);
}

#[tokio::test]
async fn api_key_in_the_query_is_removed_before_the_upstream_sees_it() {
    let (podgate, upstream) = start(json!({
        "key_source": {"query": "api_key"}, "keys": keys(),
    }))
    .await;

    let response = podgate
        .get_with_headers("a.test", "/p?b=2&api_key=beta-key&a=1", &[])
        .await;
    assert_eq!(response.status, 200, "{response:?}");
    let head = upstream.last();
    assert!(head.starts_with("GET /p?b=2&a=1 HTTP/1.1"), "{head}");
    assert!(
        !head.contains("api_key") && !head.contains("beta-key"),
        "{head}"
    );

    let refused = podgate.get_with_headers("a.test", "/p?b=2", &[]).await;
    assert_eq!(refused.status, 401, "{refused:?}");
}

#[tokio::test]
async fn api_key_as_a_bearer_token_and_kept_when_remove_key_is_false() {
    let (podgate, upstream) = start(json!({
        "key_source": {"bearer": true}, "keys": keys(), "remove_key": false,
    }))
    .await;

    let response = podgate
        .get_with_headers("a.test", "/", &[("authorization", "Bearer alpha-key")])
        .await;
    assert_eq!(response.status, 200, "{response:?}");
    assert!(
        upstream
            .last()
            .to_ascii_lowercase()
            .contains("authorization: bearer alpha-key"),
        "remove_key: false keeps it"
    );

    let basic = podgate
        .get_with_headers("a.test", "/", &[("authorization", "Basic YWxwaGE6eA==")])
        .await;
    assert_eq!(basic.status, 401, "{basic:?}");
}

#[tokio::test]
async fn api_key_bearer_key_never_reaches_the_upstream_by_default() {
    let (podgate, upstream) = start(json!({
        "key_source": {"bearer": true}, "keys": keys(),
    }))
    .await;

    let response = podgate
        .get_with_headers("a.test", "/", &[("authorization", "Bearer alpha-key")])
        .await;
    assert_eq!(response.status, 200, "{response:?}");
    let head = upstream.last().to_ascii_lowercase();
    assert!(
        !head.contains("authorization") && !head.contains("alpha-key"),
        "the bearer key leaked to the upstream although remove_key defaults to true: {head}"
    );
}

#[tokio::test]
async fn api_key_two_key_headers_are_refused_and_nothing_is_forwarded() {
    let (podgate, upstream) = start(json!({
        "key_source": {"header": "x-api-key"}, "keys": keys(),
    }))
    .await;

    let doubled = podgate
        .send_raw(
            b"GET / HTTP/1.1\r\nHost: a.test\r\nx-api-key: alpha-key\r\nx-api-key: alpha-key\r\n\
              Connection: close\r\n\r\n",
        )
        .await;
    assert_eq!(
        doubled.status, 401,
        "two x-api-key headers are ambiguous, even when both are valid: {doubled:?}"
    );
    assert_eq!(doubled.body, r#"{"error":"unauthorized"}"#);
    assert!(
        upstream.heads().is_empty(),
        "nothing was forwarded: {:?}",
        upstream.heads()
    );

    let single = podgate
        .get_with_headers("a.test", "/", &[("x-api-key", "alpha-key")])
        .await;
    assert_eq!(single.status, 200, "one header is still fine: {single:?}");
}

/// An OPA that allows a request only when `input.claims` is the `ci-bot` key's.
async fn opa_for_ci_bot() -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut seen = Vec::new();
                let mut chunk = [0_u8; 4096];
                let body = loop {
                    if let Some(at) = seen.windows(4).position(|window| window == b"\r\n\r\n")
                        && seen.len() > at + 4
                    {
                        break seen[at + 4..].to_vec();
                    }
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => seen.extend_from_slice(&chunk[..read]),
                    }
                };
                let input: Value = serde_json::from_slice(&body).unwrap_or_default();
                let claims = &input["input"]["claims"];
                let allow = claims["sub"] == "ci-bot" && claims["scope"] == "deploy";
                let answer = json!({ "result": allow }).to_string();
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{answer}",
                    answer.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn api_key_claims_reach_the_stage_after_it() {
    let opa = opa_for_ci_bot().await;
    let upstream = HeadUpstream::start().await;
    let podgate = Podgate::start().await;
    let a = with_middleware(
        app("a", &["a.test"], &[serving("r1", upstream.addr)]),
        "keys",
        "api_key",
        json!({"key_source": {"header": "x-api-key"}, "keys": keys()}),
    );
    let a = with_middleware(
        a,
        "policy",
        "opa",
        json!({"address": format!("http://{opa}/v1/data/podgate/allow")}),
    );
    let response = podgate.push_snapshot(&snapshot(1, &[a])).await;
    assert_eq!(response.status, 200, "{response:?}");

    let bot = podgate
        .get_with_headers("a.test", "/", &[("x-api-key", "alpha-key")])
        .await;
    assert_eq!(
        bot.status, 200,
        "sub and the key's claims reached opa: {bot:?}"
    );
    let ops = podgate
        .get_with_headers("a.test", "/", &[("x-api-key", "beta-key")])
        .await;
    assert_eq!(ops.status, 403, "ops has no `scope` claim: {ops:?}");
}

#[tokio::test]
async fn api_key_overview_shows_ids_and_never_a_hash_or_a_key() {
    let (podgate, _upstream) = start(json!({
        "key_source": {"header": "x-api-key"}, "keys": keys(),
    }))
    .await;
    let shown = podgate.admin_get("/v1/overview?section=apps").await.body;
    assert!(shown.contains("ci-bot") && shown.contains("ops"), "{shown}");
    assert!(
        !shown.contains(&sha256_hex("alpha-key")) && !shown.contains("alpha-key"),
        "{shown}"
    );
}
