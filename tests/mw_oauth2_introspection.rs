//! The `oauth2_introspection` middleware end to end, against a fake authorization server: which
//! tokens get through, the exact answer of each refusal, the cache, the claims the upstream sees
//! and every way the call can fail. The pure rules (config checks, the verdict on an answer, the
//! cache bounds) are unit-tested in `src/middleware/oauth2_introspection.rs`.

use crate::common;

use common::heads::HeadUpstream;
use common::idp::Idp;
use common::{Podgate, app, serving, snapshot, with_middleware};
use serde_json::{Value, json};

async fn start(idp: &Idp, extra: Value) -> (Podgate, HeadUpstream) {
    let upstream = HeadUpstream::start().await;
    let podgate = Podgate::start().await;
    let mut config = json!({"address": idp.url("/introspect")});
    if let (Some(object), Some(extra)) = (config.as_object_mut(), extra.as_object()) {
        object.extend(extra.clone());
    }
    let a = with_middleware(
        app("a", &["a.test"], &[serving("r1", upstream.addr)]),
        "introspect",
        "oauth2_introspection",
        config,
    );
    let response = podgate.push_snapshot(&snapshot(1, &[a])).await;
    assert_eq!(response.status, 200, "{response:?}");
    (podgate, upstream)
}

fn bearer(token: &str) -> [(&'static str, String); 1] {
    [("authorization", format!("Bearer {token}"))]
}

async fn get(podgate: &Podgate, token: &str) -> common::Response {
    let headers = bearer(token);
    let borrowed: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
    podgate.get_with_headers("a.test", "/", &borrowed).await
}

fn far_future() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
        + 3600
}

#[tokio::test]
async fn introspection_valid_unknown_and_missing_tokens() {
    let idp = Idp::start().await;
    idp.add_token("good", json!({"sub": "alice", "scope": "api.read"}));
    let (podgate, upstream) = start(&idp, json!({"required_scopes": ["api.read"]})).await;

    let ok = get(&podgate, "good").await;
    assert_eq!(ok.status, 200, "{ok:?}");
    assert_eq!(ok.body, "ok");

    let unknown = get(&podgate, "never-issued").await;
    assert_eq!(unknown.status, 401, "{unknown:?}");
    assert_eq!(unknown.body, r#"{"error":"unauthorized"}"#);
    assert_eq!(
        unknown.header("www-authenticate"),
        Some("Bearer realm=\"podgate\", error=\"invalid_token\"")
    );

    let calls = idp.introspect_calls();
    let missing = podgate.get_with_headers("a.test", "/", &[]).await;
    assert_eq!(missing.status, 401, "{missing:?}");
    assert_eq!(missing.body, r#"{"error":"unauthorized"}"#);
    let basic = podgate
        .get_with_headers("a.test", "/", &[("authorization", "Basic YTpi")])
        .await;
    assert_eq!(basic.status, 401, "{basic:?}");
    assert_eq!(idp.introspect_calls(), calls, "no token, no call");
    assert_eq!(upstream.heads().len(), 1, "only the good token got through");
}

#[tokio::test]
async fn introspection_scope_audience_and_expiry() {
    let idp = Idp::start().await;
    idp.add_token(
        "narrow",
        json!({"sub": "a", "scope": "openid", "aud": "api"}),
    );
    idp.add_token(
        "wide",
        json!({"sub": "a", "scope": "openid api.read", "aud": ["x", "api"]}),
    );
    idp.add_token(
        "elsewhere",
        json!({"sub": "a", "scope": "api.read", "aud": "other"}),
    );
    idp.add_token(
        "old",
        json!({"sub": "a", "scope": "api.read", "aud": "api", "exp": 1}),
    );
    idp.add_token(
        "fresh",
        json!({"sub": "a", "scope": "api.read", "aud": "api", "exp": far_future()}),
    );
    let (podgate, _upstream) = start(
        &idp,
        json!({"required_scopes": ["api.read"], "audience": "api"}),
    )
    .await;

    let missing_scope = get(&podgate, "narrow").await;
    assert_eq!(missing_scope.status, 403, "{missing_scope:?}");
    assert_eq!(missing_scope.body, r#"{"error":"forbidden"}"#);
    assert_eq!(get(&podgate, "wide").await.status, 200);
    assert_eq!(get(&podgate, "fresh").await.status, 200);
    assert_eq!(
        get(&podgate, "elsewhere").await.status,
        401,
        "another audience"
    );
    assert_eq!(get(&podgate, "old").await.status, 401, "expired");
}

#[tokio::test]
async fn introspection_cache_answers_a_second_request_without_a_call() {
    let idp = Idp::start().await;
    idp.add_token("good", json!({"sub": "alice", "scope": "api.read"}));
    let (cached, _u1) = start(&idp, json!({"cache_secs": 30})).await;

    assert_eq!(get(&cached, "good").await.status, 200);
    assert_eq!(get(&cached, "good").await.status, 200);
    assert_eq!(get(&cached, "good").await.status, 200);
    assert_eq!(idp.introspect_calls(), 1, "one call, then the cache");
    assert_eq!(get(&cached, "other").await.status, 401);
    assert_eq!(
        idp.introspect_calls(),
        2,
        "an unknown token is another call"
    );
    assert_eq!(get(&cached, "other").await.status, 401);
    assert_eq!(
        idp.introspect_calls(),
        3,
        "an inactive answer is never cached"
    );

    let plain = Idp::start().await;
    plain.add_token("good", json!({"sub": "alice"}));
    let (uncached, _u2) = start(&plain, json!({})).await;
    assert_eq!(get(&uncached, "good").await.status, 200);
    assert_eq!(get(&uncached, "good").await.status, 200);
    assert_eq!(plain.introspect_calls(), 2, "cache_secs 0 is no cache");
}

#[tokio::test]
async fn introspection_requirements_are_checked_on_cached_answers_too() {
    let idp = Idp::start().await;
    idp.add_token("narrow", json!({"sub": "a", "scope": "openid"}));
    let (podgate, _upstream) = start(
        &idp,
        json!({"cache_secs": 30, "required_scopes": ["api.read"]}),
    )
    .await;
    assert_eq!(get(&podgate, "narrow").await.status, 403);
    assert_eq!(get(&podgate, "narrow").await.status, 403);
    assert_eq!(
        idp.introspect_calls(),
        1,
        "the second refusal came from the cache"
    );
}

#[tokio::test]
async fn introspection_claims_reach_the_upstream_over_a_forged_header() {
    let idp = Idp::start().await;
    idp.add_token("good", json!({"sub": "alice", "scope": "a"}));
    let (podgate, upstream) = start(&idp, json!({"forward_claims": {"sub": "x-user"}})).await;

    let headers = [("authorization", "Bearer good"), ("x-user", "mallory")];
    let ok = podgate.get_with_headers("a.test", "/", &headers).await;
    assert_eq!(ok.status, 200, "{ok:?}");
    let head = upstream.last().to_ascii_lowercase();
    assert!(head.contains("x-user: alice"), "{head}");
    assert!(!head.contains("mallory"), "{head}");

    let refused = podgate
        .get_with_headers(
            "a.test",
            "/",
            &[("authorization", "Bearer nope"), ("x-user", "mallory")],
        )
        .await;
    assert_eq!(refused.status, 401);
    assert_eq!(upstream.heads().len(), 1);
}

#[tokio::test]
async fn introspection_authenticates_podgate_to_the_server() {
    let idp = Idp::start().await;
    idp.add_token("good", json!({"sub": "a"}));
    let (basic, _u1) = start(
        &idp,
        json!({"client_id": "podgate", "client_secret": "s3cret", "token_type_hint": "access_token"}),
    )
    .await;
    assert_eq!(get(&basic, "good").await.status, 200);
    let call = idp.last_introspect();
    assert!(
        call.head.starts_with("POST /introspect HTTP/1.1"),
        "{}",
        call.head
    );
    assert_eq!(
        call.header("content-type"),
        Some("application/x-www-form-urlencoded")
    );
    assert_eq!(
        call.header("authorization"),
        Some("Basic cG9kZ2F0ZTpzM2NyZXQ=")
    );
    assert_eq!(call.field("token").as_deref(), Some("good"));
    assert_eq!(
        call.field("token_type_hint").as_deref(),
        Some("access_token")
    );
    assert_eq!(
        call.field("client_id"),
        None,
        "with a secret the id is in the header"
    );

    let other = Idp::start().await;
    other.add_token("good", json!({"sub": "a"}));
    let (public, _u2) = start(&other, json!({"client_id": "podgate"})).await;
    assert_eq!(get(&public, "good").await.status, 200);
    let call = other.last_introspect();
    assert_eq!(call.header("authorization"), None);
    assert_eq!(call.field("client_id").as_deref(), Some("podgate"));
}

#[tokio::test]
async fn introspection_fails_closed_on_every_kind_of_outage() {
    let idp = Idp::start().await;
    idp.add_token("good", json!({"sub": "a"}));
    let (podgate, upstream) = start(&idp, json!({})).await;
    assert_eq!(get(&podgate, "good").await.status, 200);

    let unavailable = r#"{"error":"authorizer unavailable"}"#;
    idp.set_down(true);
    let down = get(&podgate, "good").await;
    assert_eq!((down.status, down.body.as_str()), (503, unavailable));
    idp.set_down(false);
    for body in ["not json", "[]", r#"{"active":"yes"}"#, "{}"] {
        idp.override_introspection(200, body);
        let malformed = get(&podgate, "good").await;
        assert_eq!(
            (malformed.status, malformed.body.as_str()),
            (503, unavailable),
            "{body}"
        );
    }
    idp.override_introspection(500, r#"{"active":true}"#);
    let broken = get(&podgate, "good").await;
    assert_eq!((broken.status, broken.body.as_str()), (503, unavailable));
    assert_eq!(
        upstream.heads().len(),
        1,
        "nothing but the first request got through"
    );

    let (refused_podgate, _u) = {
        let upstream = HeadUpstream::start().await;
        let podgate = Podgate::start().await;
        let dead = common::refused();
        let a = with_middleware(
            app("a", &["a.test"], &[serving("r1", upstream.addr)]),
            "introspect",
            "oauth2_introspection",
            json!({"address": format!("http://{}/introspect", dead.addr)}),
        );
        let response = podgate.push_snapshot(&snapshot(1, &[a])).await;
        assert_eq!(response.status, 200, "{response:?}");
        (podgate, (upstream, dead))
    };
    let refused = get(&refused_podgate, "good").await;
    assert_eq!((refused.status, refused.body.as_str()), (503, unavailable));
}

#[tokio::test]
async fn introspection_two_authorization_headers_are_refused_without_a_call() {
    let idp = Idp::start().await;
    idp.add_token("good", json!({"sub": "a"}));
    let (podgate, upstream) = start(&idp, json!({})).await;

    let doubled = podgate
        .send_raw(
            b"GET / HTTP/1.1\r\nHost: a.test\r\nAuthorization: Bearer good\r\n\
              Authorization: Bearer good\r\nConnection: close\r\n\r\n",
        )
        .await;
    assert_eq!(
        doubled.status, 401,
        "two Authorization headers are ambiguous, even when both carry a live token: {doubled:?}"
    );
    assert_eq!(doubled.body, r#"{"error":"unauthorized"}"#);
    assert_eq!(idp.introspect_calls(), 0, "no single token, no call");
    assert!(upstream.heads().is_empty(), "{:?}", upstream.heads());
}

#[tokio::test]
async fn introspection_any_status_but_200_is_an_outage_even_with_an_active_body() {
    let idp = Idp::start().await;
    let (podgate, upstream) = start(&idp, json!({})).await;

    for status in [401, 403, 404, 429] {
        idp.override_introspection(status, r#"{"active":true}"#);
        // A fresh token each time: an answer wrongly trusted would be cached under its token.
        let refused = get(&podgate, &format!("tok-{status}")).await;
        assert_eq!(
            (refused.status, refused.body.as_str()),
            (503, r#"{"error":"authorizer unavailable"}"#),
            "the server answered HTTP {status} with active:true: {refused:?}"
        );
    }
    assert!(upstream.heads().is_empty(), "{:?}", upstream.heads());
}

#[tokio::test]
async fn introspection_a_server_that_never_answers_is_a_503_within_timeout_ms() {
    let idp = Idp::start().await;
    idp.add_token("good", json!({"sub": "a"}));
    idp.set_introspect_delay_ms(5_000);
    let (podgate, upstream) = start(&idp, json!({"timeout_ms": 300})).await;

    let began = std::time::Instant::now();
    let stalled = get(&podgate, "good").await;
    let waited = began.elapsed();
    assert_eq!(
        (stalled.status, stalled.body.as_str()),
        (503, r#"{"error":"authorizer unavailable"}"#),
        "after {waited:?}: {stalled:?}"
    );
    assert!(
        waited < std::time::Duration::from_secs(3),
        "timeout_ms is 300 but the call took {waited:?}"
    );
    assert_eq!(idp.introspect_calls(), 1, "the call was made");
    assert!(upstream.heads().is_empty(), "{:?}", upstream.heads());
}
