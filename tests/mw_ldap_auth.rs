//! The `ldap_auth` middleware end to end, against a fake LDAP server that speaks the same BER
//! subset: direct and search mode, the exact answer of each refusal, the cache, filter and DN
//! injection, the empty-password bind and every way the directory can fail. The codec, the config
//! checks and posture are unit-tested in `src/middleware/ldap_auth.rs` and `ldap_auth/ber.rs`.

use crate::common;

use base64::Engine as _;
use common::heads::HeadUpstream;
use common::ldap::Ldap;
use common::{Podgate, app, serving, snapshot, with_middleware};
use serde_json::{Value, json};

const BASE: &str = "ou=people,dc=example,dc=com";

async fn start(ldap_address: &str, extra: Value) -> (Podgate, HeadUpstream) {
    let upstream = HeadUpstream::start().await;
    let podgate = Podgate::start().await;
    let mut config = json!({"address": ldap_address, "base_dn": BASE, "attribute": "uid"});
    if let (Some(object), Some(extra)) = (config.as_object_mut(), extra.as_object()) {
        object.extend(extra.clone());
    }
    let a = with_middleware(
        app("a", &["a.test"], &[serving("r1", upstream.addr)]),
        "ldap",
        "ldap_auth",
        config,
    );
    let response = podgate.push_snapshot(&snapshot(1, &[a])).await;
    assert_eq!(response.status, 200, "{response:?}");
    (podgate, upstream)
}

fn address(ldap: &Ldap) -> String {
    format!("ldap://{}", ldap.addr)
}

fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

async fn get(podgate: &Podgate, user: &str, password: &str) -> common::Response {
    podgate
        .get_with_headers("a.test", "/", &[("authorization", &basic(user, password))])
        .await
}

fn search_mode() -> Value {
    json!({
        "bind_dn": "cn=svc,dc=example,dc=com", "bind_password": "svc-secret",
        "search_filter": "(objectClass=person)",
    })
}

#[tokio::test]
async fn ldap_direct_valid_wrong_unknown_and_missing_credentials() {
    let ldap = Ldap::start(Ldap::default_directory()).await;
    let (podgate, upstream) = start(&address(&ldap), json!({})).await;

    let ok = get(&podgate, "alice", "wonderland").await;
    assert_eq!(ok.status, 200, "{ok:?}");
    assert_eq!(ok.body, "ok");

    for (user, password) in [
        ("alice", "wrong"),
        ("mallory", "wonderland"),
        ("bob", "wonderland"),
    ] {
        let refused = get(&podgate, user, password).await;
        assert_eq!(refused.status, 401, "{user}: {refused:?}");
        assert_eq!(refused.body, r#"{"error":"unauthorized"}"#);
        assert_eq!(
            refused.header("www-authenticate"),
            Some("Basic realm=\"podgate\"")
        );
    }
    let binds = ldap.binds();
    for headers in [
        &[][..],
        &[("authorization", "Bearer abc")][..],
        &[("authorization", "Basic !!!")][..],
        &[("authorization", "Basic YWxpY2U=")][..],
    ] {
        let refused = podgate.get_with_headers("a.test", "/", headers).await;
        assert_eq!(refused.status, 401, "{headers:?}: {refused:?}");
    }
    assert_eq!(ldap.binds(), binds, "no usable credentials, no bind");
    assert_eq!(upstream.heads().len(), 1);
}

#[tokio::test]
async fn ldap_an_empty_password_is_refused_before_any_call() {
    let ldap = Ldap::start(Ldap::default_directory()).await;
    let (podgate, upstream) = start(&address(&ldap), json!({})).await;

    // The fake answers success to a bind with a DN and no password, as a real server may.
    let refused = get(&podgate, "alice", "").await;
    assert_eq!(refused.status, 401, "{refused:?}");
    let empty_user = get(&podgate, "", "wonderland").await;
    assert_eq!(empty_user.status, 401, "{empty_user:?}");
    assert_eq!(
        (ldap.connections(), ldap.binds()),
        (0, 0),
        "nothing reached the directory"
    );
    assert!(upstream.heads().is_empty());
}

#[tokio::test]
async fn ldap_search_mode_finds_the_user_and_binds_as_the_entry() {
    let ldap = Ldap::start(Ldap::default_directory()).await;
    let (podgate, upstream) = start(&address(&ldap), search_mode()).await;

    assert_eq!(get(&podgate, "bob", "builder").await.status, 200);
    assert_eq!(ldap.searches(), 1);
    assert_eq!(ldap.binds(), 2, "the service account, then the user");
    assert_eq!(get(&podgate, "bob", "wonderland").await.status, 401);
    assert_eq!(
        get(&podgate, "nobody", "x").await.status,
        401,
        "no entry, no sign-in"
    );
    assert_eq!(
        get(&podgate, "svc", "svc-secret").await.status,
        401,
        "the filter keeps accounts out"
    );
    assert_eq!(upstream.heads().len(), 1);
}

#[tokio::test]
async fn ldap_a_filter_injection_user_matches_nothing() {
    let ldap = Ldap::start(Ldap::default_directory()).await;
    let (podgate, upstream) = start(&address(&ldap), search_mode()).await;

    let injected = get(&podgate, "*)(uid=*", "wonderland").await;
    assert_eq!(injected.status, 401, "{injected:?}");
    let filter = ldap.last_filter().expect("a search was made");
    assert!(
        filter.contains(r"\2a\29\28uid=\2a"),
        "the user is a value of the filter, escaped: {filter}"
    );
    assert_eq!(
        get(&podgate, "al*", "wonderland").await.status,
        401,
        "a wildcard is a literal"
    );
    assert!(upstream.heads().is_empty());

    let (direct, _upstream) = start(&address(&ldap), json!({})).await;
    assert_eq!(
        get(&direct, "alice,ou=admins", "wonderland").await.status,
        401,
        "a DN is one RDN value"
    );
}

#[tokio::test]
async fn ldap_cache_answers_a_second_check_without_the_directory() {
    let ldap = Ldap::start(Ldap::default_directory()).await;
    let (podgate, _upstream) = start(&address(&ldap), json!({"cache_secs": 30})).await;

    assert_eq!(get(&podgate, "alice", "wonderland").await.status, 200);
    assert_eq!(get(&podgate, "alice", "wonderland").await.status, 200);
    assert_eq!(ldap.binds(), 1, "one bind, then the cache");
    assert_eq!(get(&podgate, "alice", "wrong").await.status, 401);
    assert_eq!(get(&podgate, "alice", "wrong").await.status, 401);
    assert_eq!(ldap.binds(), 3, "a refusal is never cached");

    let other = Ldap::start(Ldap::default_directory()).await;
    let (plain, _upstream) = start(&address(&other), json!({})).await;
    assert_eq!(get(&plain, "alice", "wonderland").await.status, 200);
    assert_eq!(get(&plain, "alice", "wonderland").await.status, 200);
    assert_eq!(other.binds(), 2, "cache_secs 0 is no cache");
}

#[tokio::test]
async fn ldap_fails_closed_on_every_kind_of_outage() {
    let unavailable = r#"{"error":"authentication unavailable"}"#;
    let ldap = Ldap::start(Ldap::default_directory()).await;
    let (podgate, upstream) = start(&address(&ldap), json!({})).await;
    assert_eq!(get(&podgate, "alice", "wonderland").await.status, 200);

    ldap.set_down(true);
    let down = get(&podgate, "alice", "wonderland").await;
    assert_eq!((down.status, down.body.as_str()), (503, unavailable));
    ldap.set_down(false);
    for code in [51, 52, 53] {
        ldap.set_busy_code(Some(code));
        let busy = get(&podgate, "alice", "wonderland").await;
        assert_eq!(
            (busy.status, busy.body.as_str()),
            (503, unavailable),
            "result code {code}"
        );
    }
    ldap.set_busy_code(None);
    assert_eq!(
        get(&podgate, "alice", "wonderland").await.status,
        200,
        "back up"
    );
    assert_eq!(upstream.heads().len(), 2);

    let dead = common::refused();
    let (refused_podgate, _upstream) = start(&format!("ldap://{}", dead.addr), json!({})).await;
    let refused = get(&refused_podgate, "alice", "wonderland").await;
    assert_eq!((refused.status, refused.body.as_str()), (503, unavailable));

    let (wrong_service, _upstream) = start(
        &address(&ldap),
        json!({"bind_dn": "cn=svc,dc=example,dc=com", "bind_password": "not-the-password"}),
    )
    .await;
    let broken = get(&wrong_service, "alice", "wonderland").await;
    assert_eq!(
        (broken.status, broken.body.as_str()),
        (503, unavailable),
        "a service account the directory refuses is an outage, not a user's 401"
    );
}

#[tokio::test]
async fn ldap_the_user_reaches_the_upstream_and_the_credential_does_not() {
    let ldap = Ldap::start(Ldap::default_directory()).await;
    let (podgate, upstream) = start(
        &address(&ldap),
        json!({"forward_username_header": "x-forwarded-user"}),
    )
    .await;

    let headers = [
        ("authorization", basic("alice", "wonderland")),
        ("x-forwarded-user", "mallory".to_owned()),
    ];
    let borrowed: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
    let ok = podgate.get_with_headers("a.test", "/", &borrowed).await;
    assert_eq!(ok.status, 200, "{ok:?}");
    let head = upstream.last().to_ascii_lowercase();
    assert!(head.contains("x-forwarded-user: alice"), "{head}");
    assert!(
        !head.contains("mallory") && !head.contains("authorization"),
        "{head}"
    );

    let (kept, kept_upstream) =
        start(&address(&ldap), json!({"remove_authorization": false})).await;
    assert_eq!(get(&kept, "alice", "wonderland").await.status, 200);
    assert!(
        kept_upstream
            .last()
            .to_ascii_lowercase()
            .contains("authorization: basic")
    );
}
