//! An `mcp_gateway` behind a `jwt_auth` that is an OAuth 2.0 protected resource (RFC 9728): the
//! metadata document, the `401` challenge that points at it, the audience a token must carry, and
//! a valid token reaching the gateway. The block's checks and the well-known paths are
//! unit-tested in `src/middleware/jwt_auth.rs`.

use crate::common;

use crate::fake;
use crate::signer;

use std::net::SocketAddr;

use common::{Podgate, app, serving, with_middleware};
use fake::{BIG_BUDGET, Behavior, Client, Fake, budgeted, push, server};
use serde_json::{Value, json};
use signer::{Signer, now};

const RESOURCE: &str = "https://mcp.example.com/mcp";
const METADATA_PATH: &str = "/.well-known/oauth-protected-resource/mcp";
const METADATA_URL: &str = "https://mcp.example.com/.well-known/oauth-protected-resource/mcp";

fn token(key: &Signer, audience: &str) -> String {
    key.sign(
        "ES256",
        &json!({}),
        &json!({"sub": "ann", "aud": audience, "exp": now() + 600}),
    )
}

fn jwt_config(key: &Signer) -> Value {
    json!({
        "keys": {"keys": [key.jwk()]},
        "algorithms": ["ES256"],
        "audiences": [RESOURCE],
        "protected_resource": {
            "resource": RESOURCE,
            "authorization_servers": ["https://idp.example.com"],
            "scopes_supported": ["tools.read"],
        },
    })
}

struct Rig {
    podgate: Podgate,
    key: Signer,
    upstream: Fake,
}

async fn start() -> Rig {
    let podgate = Podgate::start().await;
    let key = Signer::es256("k");
    let upstream = Fake::mcp(&Behavior::new("alpha", &["search", "read"])).await;
    let unused: SocketAddr = "127.0.0.1:9".parse().expect("addr");
    let base = with_middleware(
        app("mcp", &["mcp.test"], &[serving("r1", unused)]),
        "login",
        "jwt_auth",
        jwt_config(&key),
    );
    let mut guarded = with_middleware(
        base,
        "gateway",
        "mcp_gateway",
        json!({ "servers": [server("alpha", upstream.addr)] }),
    );
    guarded["tenant"] = json!("t1");
    // Both stages run on every request of the router, the login first.
    let chain = json!(["login", "gateway"]);
    guarded["default_chain"] = chain;
    push(&podgate, &budgeted(1, &[guarded], BIG_BUDGET)).await;
    Rig {
        podgate,
        key,
        upstream,
    }
}

#[tokio::test]
async fn the_metadata_document_is_public_and_exact() {
    let rig = start().await;

    let answer = rig.podgate.get("mcp.test", METADATA_PATH).await;
    assert_eq!(answer.status, 200, "{answer:?}");
    assert_eq!(answer.header("content-type"), Some("application/json"));
    assert_eq!(answer.header("cache-control"), Some("max-age=300"));
    assert_eq!(answer.header("access-control-allow-origin"), Some("*"));
    assert_eq!(
        answer.json(),
        json!({
            "resource": RESOURCE,
            "authorization_servers": ["https://idp.example.com"],
            "scopes_supported": ["tools.read"],
            "bearer_methods_supported": ["header"],
        })
    );

    let head = rig
        .podgate
        .request("HEAD", "mcp.test", METADATA_PATH, &[])
        .await;
    assert_eq!(head.status, 200);
    assert!(head.body.is_empty(), "a HEAD has no body: {head:?}");
    assert!(
        rig.upstream.requests().is_empty(),
        "the document is podgate's own answer"
    );

    // Only that path, and only for reads.
    let elsewhere = rig
        .podgate
        .get("mcp.test", "/.well-known/oauth-protected-resource")
        .await;
    assert_eq!(elsewhere.status, 401, "{elsewhere:?}");
    let posted = rig
        .podgate
        .request("POST", "mcp.test", METADATA_PATH, &[])
        .await;
    assert_eq!(
        posted.status, 401,
        "a POST is not a metadata request: {posted:?}"
    );
}

#[tokio::test]
async fn a_request_without_a_token_is_told_where_the_metadata_is() {
    let rig = start().await;
    let client = Client::new(&rig.podgate, "mcp.test");
    let answer = client
        .post(
            None,
            &[],
            &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        )
        .await;
    assert_eq!(answer.status, 401, "{answer:?}");
    let challenge = answer.header("www-authenticate").expect("a challenge");
    assert!(
        challenge.starts_with("Bearer realm=\"podgate\""),
        "{challenge}"
    );
    assert!(
        challenge.contains(&format!("resource_metadata=\"{METADATA_URL}\"")),
        "{challenge}"
    );
}

#[tokio::test]
async fn a_token_for_another_resource_is_refused_and_a_valid_one_reaches_the_gateway() {
    let rig = start().await;

    let other = Client::new(&rig.podgate, "mcp.test")
        .with_token(&token(&rig.key, "https://other.example.com/mcp"));
    let refused = other
        .post(
            None,
            &[],
            &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        )
        .await;
    assert_eq!(
        refused.status, 401,
        "a token meant for another resource: {refused:?}"
    );
    assert!(
        refused
            .header("www-authenticate")
            .is_some_and(|value| value.contains("resource_metadata")),
        "{refused:?}"
    );
    assert!(rig.upstream.requests().is_empty());

    let good = Client::new(&rig.podgate, "mcp.test").with_token(&token(&rig.key, RESOURCE));
    let session = good.initialize().await;
    assert_eq!(good.list(&session).await, ["alpha__search", "alpha__read"]);
    assert!(!rig.upstream.requests().is_empty(), "the gateway served it");
}
