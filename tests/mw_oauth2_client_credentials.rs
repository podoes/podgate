//! The `oauth2_client_credentials` middleware end to end, against a fake token endpoint: the token
//! the upstream gets, the single flight and the refresh, the form and the client authentication of
//! the call, `client` mode, and every way the token endpoint can fail. The pure rules (config
//! checks, the token answer, the margin, posture) are unit-tested in
//! `src/middleware/oauth2_client_credentials.rs`.

use crate::common;

use std::sync::Arc;
use std::time::Duration;

use common::heads::HeadUpstream;
use common::idp::Idp;
use common::{Podgate, app, serving, snapshot, with_middleware};
use serde_json::{Value, json};

async fn start(idp: &Idp, extra: Value) -> (Arc<Podgate>, HeadUpstream) {
    let upstream = HeadUpstream::start().await;
    let podgate = Podgate::start().await;
    let mut config = json!({
        "token_url": idp.url("/token"), "mode": "gateway",
        "client_id": "podgate", "client_secret": "s3cret",
    });
    if let (Some(object), Some(extra)) = (config.as_object_mut(), extra.as_object()) {
        object.extend(extra.clone());
    }
    let a = with_middleware(
        app("a", &["a.test"], &[serving("r1", upstream.addr)]),
        "token",
        "oauth2_client_credentials",
        config,
    );
    let response = podgate.push_snapshot(&snapshot(1, &[a])).await;
    assert_eq!(response.status, 200, "{response:?}");
    (Arc::new(podgate), upstream)
}

fn authorization(head: &str) -> Option<String> {
    head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("authorization")
            .then(|| value.trim().to_owned())
    })
}

#[tokio::test]
async fn client_credentials_gateway_token_replaces_the_clients_and_is_kept() {
    let idp = Idp::start().await;
    let (podgate, upstream) = start(
        &idp,
        json!({"scopes": ["orders.write", "orders.read"], "audience": "api"}),
    )
    .await;

    for _ in 0..3 {
        let response = podgate
            .get_with_headers("a.test", "/", &[("authorization", "Bearer client-token")])
            .await;
        assert_eq!(response.status, 200, "{response:?}");
    }
    for head in upstream.heads() {
        assert_eq!(
            authorization(&head).as_deref(),
            Some("Bearer tok-1"),
            "{head}"
        );
        assert!(!head.contains("client-token"), "{head}");
    }
    assert_eq!(idp.token_calls(), 1, "one token for three requests");

    let call = idp.last_token();
    assert!(
        call.head.starts_with("POST /token HTTP/1.1"),
        "{}",
        call.head
    );
    assert_eq!(
        call.field("grant_type").as_deref(),
        Some("client_credentials")
    );
    assert_eq!(
        call.field("scope").as_deref(),
        Some("orders.write orders.read")
    );
    assert_eq!(call.field("audience").as_deref(), Some("api"));
    assert_eq!(
        call.header("authorization"),
        Some("Basic cG9kZ2F0ZTpzM2NyZXQ=")
    );
    assert_eq!(
        call.field("client_secret"),
        None,
        "auth_method header keeps the secret out of the form"
    );

    let without = podgate.get("a.test", "/").await;
    assert_eq!(
        without.status, 200,
        "a request with no Authorization gets one too"
    );
    assert_eq!(
        authorization(&upstream.last()).as_deref(),
        Some("Bearer tok-1")
    );
}

#[tokio::test]
async fn client_credentials_body_authentication_puts_the_client_in_the_form() {
    let idp = Idp::start().await;
    let (podgate, _upstream) = start(&idp, json!({"auth_method": "body"})).await;
    assert_eq!(podgate.get("a.test", "/").await.status, 200);
    let call = idp.last_token();
    assert_eq!(call.header("authorization"), None);
    assert_eq!(call.field("client_id").as_deref(), Some("podgate"));
    assert_eq!(call.field("client_secret").as_deref(), Some("s3cret"));
    assert_eq!(call.field("scope"), None, "no scopes, no scope field");
}

#[tokio::test]
async fn client_credentials_concurrent_requests_share_one_fetch() {
    let idp = Idp::start().await;
    idp.set_token_delay_ms(300);
    let (podgate, upstream) = start(&idp, json!({})).await;
    let mut tasks = Vec::new();
    for _ in 0..12 {
        let podgate = Arc::clone(&podgate);
        tasks.push(tokio::spawn(async move {
            podgate.get("a.test", "/").await.status
        }));
    }
    for task in tasks {
        assert_eq!(task.await.expect("task"), 200);
    }
    assert_eq!(idp.token_calls(), 1, "twelve waiters, one token request");
    assert!(
        upstream
            .heads()
            .iter()
            .all(|head| authorization(head).as_deref() == Some("Bearer tok-1")),
    );
}

#[tokio::test]
async fn client_credentials_token_is_requested_again_inside_the_margin() {
    let idp = Idp::start().await;
    // 31 s of life against a 30 s margin: the token is stale a second after it is issued.
    idp.set_expires_in(Some(31));
    let (podgate, upstream) = start(&idp, json!({})).await;

    assert_eq!(podgate.get("a.test", "/").await.status, 200);
    assert_eq!(podgate.get("a.test", "/").await.status, 200);
    assert_eq!(idp.token_calls(), 1, "still fresh right after issue");
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert_eq!(podgate.get("a.test", "/").await.status, 200);
    assert_eq!(
        idp.token_calls(),
        2,
        "refreshed once the margin was crossed"
    );
    assert_eq!(
        authorization(&upstream.last()).as_deref(),
        Some("Bearer tok-2")
    );

    let (idp, no_expiry_podgate) = {
        let idp = Idp::start().await;
        idp.set_expires_in(None);
        let (podgate, _upstream) = start(&idp, json!({})).await;
        (idp, podgate)
    };
    for _ in 0..3 {
        assert_eq!(no_expiry_podgate.get("a.test", "/").await.status, 200);
    }
    assert_eq!(idp.token_calls(), 3, "no expires_in, no keeping");
}

#[tokio::test]
async fn client_credentials_token_endpoint_failures_are_502() {
    let unavailable = r#"{"error":"token endpoint unavailable"}"#;
    let idp = Idp::start().await;
    idp.set_down(true);
    let (podgate, upstream) = start(&idp, json!({})).await;
    let down = podgate.get("a.test", "/").await;
    assert_eq!((down.status, down.body.as_str()), (502, unavailable));
    idp.set_down(false);

    idp.set_token_type("mac");
    let wrong_type = podgate.get("a.test", "/").await;
    assert_eq!(
        (wrong_type.status, wrong_type.body.as_str()),
        (502, unavailable)
    );
    idp.set_token_type("BEARER");
    assert_eq!(
        podgate.get("a.test", "/").await.status,
        200,
        "the type is case-insensitive"
    );
    assert_eq!(
        upstream.heads().len(),
        1,
        "nothing got through on a failure"
    );

    let refusing = Idp::start().await;
    refusing.require_client("someone-else", "x");
    let (refused, _upstream) = start(&refusing, json!({})).await;
    let wrong_client = refused.get("a.test", "/").await;
    assert_eq!(
        (wrong_client.status, wrong_client.body.as_str()),
        (502, unavailable),
        "in gateway mode a refused client is podgate's own misconfiguration"
    );
}

#[tokio::test]
async fn client_credentials_client_mode_exchanges_the_callers_credentials() {
    let idp = Idp::start().await;
    idp.require_client("alice", "wonderland");
    let upstream = HeadUpstream::start().await;
    let podgate = Podgate::start().await;
    let a = with_middleware(
        app("a", &["a.test"], &[serving("r1", upstream.addr)]),
        "token",
        "oauth2_client_credentials",
        json!({"token_url": idp.url("/token"), "mode": "client", "scopes": ["read"]}),
    );
    let response = podgate.push_snapshot(&snapshot(1, &[a])).await;
    assert_eq!(response.status, 200, "{response:?}");

    // alice:wonderland
    let good = [("authorization", "Basic YWxpY2U6d29uZGVybGFuZA==")];
    for _ in 0..2 {
        let ok = podgate.get_with_headers("a.test", "/", &good).await;
        assert_eq!(ok.status, 200, "{ok:?}");
    }
    assert_eq!(
        authorization(&upstream.last()).as_deref(),
        Some("Bearer tok-1")
    );
    assert!(
        !upstream.last().contains("YWxpY2U6"),
        "the caller's Basic never reaches the upstream"
    );
    assert_eq!(idp.token_calls(), 1, "the same credentials share one token");

    let wrong = podgate
        .get_with_headers(
            "a.test",
            "/",
            &[("authorization", "Basic YWxpY2U6d3Jvbmc=")],
        )
        .await;
    assert_eq!(wrong.status, 401, "{wrong:?}");
    assert_eq!(wrong.body, r#"{"error":"unauthorized"}"#);
    assert_eq!(
        wrong.header("www-authenticate"),
        Some("Basic realm=\"podgate\"")
    );

    let calls = idp.token_calls();
    for headers in [
        &[][..],
        &[("authorization", "Bearer abc")][..],
        &[("authorization", "Basic !!!")][..],
        &[("authorization", "Basic YWxpY2U6")][..],
    ] {
        let refused = podgate.get_with_headers("a.test", "/", headers).await;
        assert_eq!(refused.status, 401, "{headers:?}: {refused:?}");
        assert_eq!(
            refused.header("www-authenticate"),
            Some("Basic realm=\"podgate\"")
        );
    }
    assert_eq!(
        idp.token_calls(),
        calls,
        "a missing or malformed header never reaches the endpoint"
    );
    assert_eq!(upstream.heads().len(), 2);
}

#[tokio::test]
async fn client_credentials_client_mode_maps_the_endpoint_refusals_to_401_and_the_rest_to_502() {
    let idp = Idp::start().await;
    let upstream = HeadUpstream::start().await;
    let podgate = Podgate::start().await;
    let a = with_middleware(
        app("a", &["a.test"], &[serving("r1", upstream.addr)]),
        "token",
        "oauth2_client_credentials",
        json!({"token_url": idp.url("/token"), "mode": "client"}),
    );
    let response = podgate.push_snapshot(&snapshot(1, &[a])).await;
    assert_eq!(response.status, 200, "{response:?}");

    // alice:wonderland
    let credentials = [("authorization", "Basic YWxpY2U6d29uZGVybGFuZA==")];
    for (status, body) in [(400, r#"{"error":"invalid_grant"}"#), (401, "{}")] {
        idp.override_token(status, body);
        let refused = podgate.get_with_headers("a.test", "/", &credentials).await;
        assert_eq!(
            (refused.status, refused.body.as_str()),
            (401, r#"{"error":"unauthorized"}"#),
            "the endpoint answered HTTP {status}, the caller's credentials are wrong: {refused:?}"
        );
        assert_eq!(
            refused.header("www-authenticate"),
            Some("Basic realm=\"podgate\"")
        );
    }
    for status in [403, 500] {
        idp.override_token(status, "{}");
        let broken = podgate.get_with_headers("a.test", "/", &credentials).await;
        assert_eq!(
            (broken.status, broken.body.as_str()),
            (502, r#"{"error":"token endpoint unavailable"}"#),
            "HTTP {status} is not a verdict on the caller: {broken:?}"
        );
    }
    assert!(upstream.heads().is_empty(), "{:?}", upstream.heads());
}
