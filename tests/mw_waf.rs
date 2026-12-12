//! The `waf` middleware end to end on the real binary: which requests the rules block, what the
//! client and the upstream see, `detect` mode and its counters, the body limit, the rule ids in
//! the access log, and the operator's rule sets that tenants may name. The engine and the
//! posture are unit-tested in `src/middleware/waf.rs`.

use crate::common;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use common::heads::HeadUpstream;
use common::{Podgate, app, serving, snapshot, with_middleware};
use serde_json::{Value, json};

const RULES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/waf/rules.conf");

/// A file of its own for one test, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn write(name: &str, contents: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "podgate-waf-{name}-{}-{}.json",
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

fn rulesets(tenants: &[&str]) -> Scratch {
    Scratch::write(
        "rulesets",
        &json!({"crs": {"conf": RULES, "tenants": tenants}}).to_string(),
    )
}

struct Rig {
    podgate: Podgate,
    upstream: HeadUpstream,
    _file: Scratch,
}

async fn start(config: Value) -> Rig {
    let file = rulesets(&["t1"]);
    let podgate = Podgate::start_with_env(&[("WAF_RULESETS_FILE", file.text())]).await;
    let upstream = HeadUpstream::start().await;
    let guarded = with_middleware(
        app("a", &["a.test"], &[serving("r1", upstream.addr)]),
        "waf",
        "waf",
        config,
    );
    let response = podgate.push_snapshot(&snapshot(1, &[guarded])).await;
    assert_eq!(response.status, 200, "{response:?}");
    Rig {
        podgate,
        upstream,
        _file: file,
    }
}

fn post_form(body: &str) -> Vec<u8> {
    format!(
        "POST /login HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn metric(text: &str, series: &str) -> u64 {
    text.lines()
        .find_map(|line| line.strip_prefix(series)?.trim().parse().ok())
        .unwrap_or(0)
}

#[tokio::test]
async fn waf_blocks_an_injection_in_the_query_and_passes_a_plain_request() {
    let rig = start(json!({"ruleset": "crs"})).await;

    let blocked = rig.podgate.get("a.test", "/?id=1'%20OR%20'1'='1").await;
    assert_eq!(blocked.status, 403, "{blocked:?}");
    assert_eq!(blocked.body, r#"{"error":"request blocked"}"#);
    assert!(
        rig.upstream.heads().is_empty(),
        "a blocked request never reaches the upstream"
    );

    let plain = rig.podgate.get("a.test", "/?q=select%20from%20menu").await;
    assert_eq!(plain.status, 200, "{plain:?}");
    assert_eq!(rig.upstream.heads().len(), 1);
}

#[tokio::test]
async fn waf_a_rule_in_phase_one_decides_before_any_body_is_read() {
    let rig = start(json!({"ruleset": "crs"})).await;

    let scanner = rig
        .podgate
        .get_with_headers("a.test", "/", &[("User-Agent", "sqlmap/1.7")])
        .await;
    assert_eq!(scanner.status, 403, "{scanner:?}");
    let teapot = rig.podgate.get("a.test", "/teapot").await;
    assert_eq!(teapot.status, 418, "the rule picks the status: {teapot:?}");
    assert_eq!(teapot.body, r#"{"error":"request blocked"}"#);
    assert!(rig.upstream.heads().is_empty());
}

#[tokio::test]
async fn waf_inspects_a_form_body_and_hands_it_on_unchanged() {
    let rig = start(json!({"ruleset": "crs"})).await;

    let blocked = rig
        .podgate
        .send_raw(&post_form("user=admin&pass=1'%20OR%20'1'='1"))
        .await;
    assert_eq!(blocked.status, 403, "{blocked:?}");
    assert!(rig.upstream.heads().is_empty());

    let body = "user=alice&note=select+from+menu";
    let passed = rig.podgate.send_raw(&post_form(body)).await;
    assert_eq!(passed.status, 200, "{passed:?}");
    assert_eq!(rig.upstream.bodies(), [body.as_bytes()]);
}

#[tokio::test]
async fn waf_without_body_inspection_a_body_is_not_read() {
    let rig = start(json!({"ruleset": "crs", "inspect_body": false})).await;
    let passed = rig
        .podgate
        .send_raw(&post_form("pass=1'%20OR%20'1'='1"))
        .await;
    assert_eq!(passed.status, 200, "the body is left alone: {passed:?}");
    let blocked = rig.podgate.get("a.test", "/?id=1'%20OR%20'1'='1").await;
    assert_eq!(blocked.status, 403, "the query still is: {blocked:?}");
}

#[tokio::test]
async fn waf_detect_mode_lets_everything_through_and_counts() {
    let rig = start(json!({"ruleset": "crs", "mode": "detect"})).await;

    let sqli = rig.podgate.get("a.test", "/?id=1'%20OR%20'1'='1").await;
    assert_eq!(sqli.status, 200, "{sqli:?}");
    let teapot = rig.podgate.get("a.test", "/teapot").await;
    assert_eq!(teapot.status, 200, "{teapot:?}");
    let plain = rig.podgate.get("a.test", "/menu").await;
    assert_eq!(plain.status, 200);
    assert_eq!(rig.upstream.heads().len(), 3);

    let metrics = rig.podgate.admin_get("/metrics").await.body;
    let series = |name: &str| format!(r#"{name}{{tenant="t1",app="a"}}"#);
    assert_eq!(metric(&metrics, &series("podgate_waf_detected_total")), 2);
    assert_eq!(metric(&metrics, &series("podgate_waf_blocked_total")), 0);
}

#[tokio::test]
async fn waf_block_mode_counts_what_it_blocks() {
    let rig = start(json!({"ruleset": "crs"})).await;
    for _ in 0..3 {
        assert_eq!(rig.podgate.get("a.test", "/teapot").await.status, 418);
    }
    assert_eq!(
        rig.podgate.get("a.test", "/watch").await.status,
        200,
        "a rule that only passes"
    );
    let metrics = rig.podgate.admin_get("/metrics").await.body;
    let series = |name: &str| format!(r#"{name}{{tenant="t1",app="a"}}"#);
    assert_eq!(metric(&metrics, &series("podgate_waf_blocked_total")), 3);
    assert_eq!(metric(&metrics, &series("podgate_waf_detected_total")), 0);
}

#[tokio::test]
async fn waf_a_body_over_the_limit_is_refused_in_block_mode_and_counted_in_detect() {
    let big = "x".repeat(2000);
    let request = |length: usize| {
        let body = &big[..length];
        post_form(&format!("note={}", &body[..length.saturating_sub(5)]))
    };

    let block = start(json!({"ruleset": "crs", "max_body_bytes": 1024})).await;
    let refused = block.podgate.send_raw(&request(2000)).await;
    assert_eq!(refused.status, 413, "{refused:?}");
    assert_eq!(
        refused.body,
        r#"{"error":"request body too large for inspection"}"#
    );
    assert!(block.upstream.heads().is_empty());
    assert_eq!(block.podgate.send_raw(&request(500)).await.status, 200);

    let detect = start(json!({"ruleset": "crs", "mode": "detect", "max_body_bytes": 1024})).await;
    let passed = detect.podgate.send_raw(&request(2000)).await;
    assert_eq!(
        passed.status, 200,
        "detect passes it uninspected: {passed:?}"
    );
    let metrics = detect.podgate.admin_get("/metrics").await.body;
    assert_eq!(
        metric(
            &metrics,
            r#"podgate_waf_uninspected_total{tenant="t1",app="a"}"#
        ),
        1
    );
}

#[tokio::test]
async fn waf_a_chunked_body_over_the_limit_is_refused() {
    let rig = start(json!({"ruleset": "crs", "mode": "detect", "max_body_bytes": 64})).await;
    let chunk = "y".repeat(100);
    let request = format!(
        "POST /login HTTP/1.1\r\nHost: a.test\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{chunk}\r\n0\r\n\r\n",
        chunk.len()
    );
    let refused = rig.podgate.send_raw(request.as_bytes()).await;
    assert_eq!(
        refused.status, 413,
        "what was read cannot be put back, so even detect refuses: {refused:?}"
    );
}

#[tokio::test]
async fn waf_an_upgrade_header_does_not_exempt_a_body_from_inspection() {
    let rig = start(json!({"ruleset": "crs"})).await;
    let body = "user=admin&pass=1'%20OR%20'1'='1";
    for upgrade in ["websocket", "h2c"] {
        let request = format!(
            "POST /login HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nUpgrade: {upgrade}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let blocked = rig.podgate.send_raw(request.as_bytes()).await;
        assert_eq!(
            blocked.status, 403,
            "an injection behind `Upgrade: {upgrade}` is blocked: {blocked:?}"
        );
    }
    let chunked = format!(
        "POST /login HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\nUpgrade: websocket\r\nConnection: close\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
        body.len()
    );
    let blocked = rig.podgate.send_raw(chunked.as_bytes()).await;
    assert_eq!(
        blocked.status, 403,
        "a chunked injection behind `Upgrade` is blocked: {blocked:?}"
    );
    assert!(
        rig.upstream.bodies().is_empty(),
        "no injection reached the upstream: {:?}",
        rig.upstream.bodies()
    );

    let handshake = rig
        .podgate
        .send_raw(b"GET /chat HTTP/1.1\r\nHost: a.test\r\nUpgrade: websocket\r\nConnection: close\r\n\r\n")
        .await;
    assert_eq!(
        handshake.status, 200,
        "a handshake has no body to hold: {handshake:?}"
    );
    assert_eq!(rig.upstream.heads().len(), 1);
}

#[tokio::test]
async fn waf_a_rule_set_is_named_by_the_operator_and_listed_for_the_tenant() {
    let file = rulesets(&["t2"]);
    let podgate = Podgate::start_with_env(&[("WAF_RULESETS_FILE", file.text())]).await;
    let upstream = HeadUpstream::start().await;
    let push = |version: u64, ruleset: &str| {
        let guarded = with_middleware(
            app("a", &["a.test"], &[serving("r1", upstream.addr)]),
            "waf",
            "waf",
            json!({"ruleset": ruleset}),
        );
        let pushed = snapshot(version, &[guarded]);
        let podgate = &podgate;
        async move { podgate.push_snapshot(&pushed).await }
    };
    let foreign = push(1, "crs").await;
    assert_eq!(foreign.status, 422, "{foreign:?}");
    assert_eq!(
        foreign.json()["conflicts"][0]["code"],
        "waf_ruleset_forbidden"
    );
    let unknown = push(2, "nobody").await;
    assert_eq!(unknown.status, 422, "{unknown:?}");
    assert_eq!(
        unknown.json()["conflicts"][0]["code"],
        "unknown_waf_ruleset"
    );
    let none = Podgate::start().await;
    let without = {
        let guarded = with_middleware(
            app("a", &["a.test"], &[serving("r1", upstream.addr)]),
            "waf",
            "waf",
            json!({"ruleset": "crs"}),
        );
        none.push_snapshot(&snapshot(1, &[guarded])).await
    };
    assert_eq!(without.status, 422, "no rule sets declared: {without:?}");
    assert_eq!(
        without.json()["conflicts"][0]["code"],
        "unknown_waf_ruleset"
    );
}

#[tokio::test]
async fn waf_a_tenant_cannot_hold_a_body_its_budget_cannot_pay_for() {
    let rig = start(json!({"ruleset": "crs"})).await;
    let mut pushed = snapshot(
        2,
        &[with_middleware(
            app("a", &["a.test"], &[serving("r1", rig.upstream.addr)]),
            "waf",
            "waf",
            json!({"ruleset": "crs"}),
        )],
    );
    pushed["tenants"] = json!([{"id": "t1", "weight": 1, "budget": {"max_inflight": 10, "max_buffer_bytes": 4096}}]);
    let refused = rig.podgate.push_snapshot(&pushed).await;
    assert_eq!(refused.status, 422, "{refused:?}");
    assert_eq!(refused.json()["conflicts"][0]["code"], "invalid_middleware");
}

#[tokio::test]
async fn waf_matched_rule_ids_reach_the_access_log_when_asked_for() {
    let dir = std::env::temp_dir().join(format!("podgate-waf-log-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let log = dir.join("access.log");
    let file = rulesets(&["t1"]);
    let podgate = Podgate::start_with_env(&[
        ("WAF_RULESETS_FILE", file.text()),
        ("ACCESS_LOG_FILE", log.to_str().expect("utf-8")),
    ])
    .await;
    let upstream = HeadUpstream::start().await;
    let guarded = with_middleware(
        app("a", &["a.test"], &[serving("r1", upstream.addr)]),
        "waf",
        "waf",
        json!({"ruleset": "crs"}),
    );
    let mut pushed = snapshot(1, &[guarded]);
    pushed["observability"] =
        json!({"access_log": {"fields": {"names": {"waf_rules": "keep", "query": "keep"}}}});
    assert_eq!(podgate.push_snapshot(&pushed).await.status, 200);

    assert_eq!(
        podgate.get("a.test", "/?id=1'%20OR%20'1'='1").await.status,
        403
    );
    assert_eq!(podgate.get("a.test", "/menu").await.status, 200);
    let lines = wait_for_lines(&log, 2).await;
    let blocked: Value = serde_json::from_str(&lines[0]).expect("a JSON line");
    let plain: Value = serde_json::from_str(&lines[1]).expect("a JSON line");
    assert_eq!(blocked["waf_rules"], "942100", "{blocked}");
    assert_eq!(blocked["reason"], "waf_blocked");
    assert_eq!(plain["waf_rules"], Value::Null, "{plain}");
    let text = lines.join("\n");
    assert!(
        !text.contains("OR '1'"),
        "the matched data is not logged: {text}"
    );
    std::fs::remove_dir_all(&dir).expect("clean up");
}

async fn wait_for_lines(path: &Path, count: usize) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let found: Vec<String> = std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect();
        if found.len() >= count || Instant::now() > deadline {
            assert!(found.len() >= count, "{} has {found:?}", path.display());
            return found;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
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
fn waf_bad_rulesets_file_stops_startup() {
    let dir = std::env::temp_dir().join(format!("podgate-waf-startup-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let broken = dir.join("broken.conf");
    std::fs::write(&broken, "SecRule this is not a rule\n").expect("write");
    let cases = [
        ("not json".to_owned(), "WAF_RULESETS_FILE"),
        (
            r#"{"crs": {"conf": "/x", "tenants": ["t1"], "bogus": 1}}"#.to_owned(),
            "bogus",
        ),
        (
            r#"{"Bad Name": {"conf": "/x", "tenants": ["t1"]}}"#.to_owned(),
            "Bad Name",
        ),
        (
            r#"{"crs": {"conf": "/x", "tenants": []}}"#.to_owned(),
            "tenants",
        ),
        (
            r#"{"crs": {"conf": "/nonexistent/rules.conf", "tenants": ["t1"]}}"#.to_owned(),
            "/nonexistent/rules.conf",
        ),
        (
            format!(
                r#"{{"crs": {{"conf": {:?}, "tenants": ["t1"]}}}}"#,
                broken.display().to_string()
            ),
            "crs",
        ),
    ];
    for (contents, wanted) in cases {
        let file = dir.join("bad.json");
        std::fs::write(&file, &contents).expect("write");
        let (failed, stderr) = startup_failure(
            &dir,
            &[("WAF_RULESETS_FILE", file.to_str().expect("utf-8"))],
        );
        assert!(failed, "{contents}: podgate did not stop:\n{stderr}");
        assert!(
            stderr.contains("WAF_RULESETS_FILE") && stderr.contains(wanted),
            "{contents}: expected WAF_RULESETS_FILE and {wanted:?} in:\n{stderr}"
        );
    }
    let (failed, stderr) = startup_failure(&dir, &[("WAF_MAX_CONCURRENT", "0")]);
    assert!(failed && stderr.contains("WAF_MAX_CONCURRENT"), "{stderr}");
    std::fs::remove_dir_all(&dir).expect("clean up");
}

/// Loads a real OWASP Core Rule Set from `CRS_DIR` (a checkout whose `crs-setup.conf.example` and
/// `rules/` are as upstream ships them) at the default paranoia level.
#[tokio::test]
#[ignore = "a measurement, not a check: needs the OWASP CRS in CRS_DIR"]
async fn waf_the_real_core_rule_set_passes_a_plain_request_and_blocks_an_injection() {
    let dir = PathBuf::from(std::env::var("CRS_DIR").expect("CRS_DIR names an OWASP CRS checkout"));
    let work = std::env::temp_dir().join(format!("podgate-waf-crs-{}", std::process::id()));
    std::fs::create_dir_all(&work).expect("dir");
    let main = work.join("main.conf");
    std::fs::write(
        &main,
        format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\nInclude {setup}\nInclude {rules}/*.conf\n",
            setup = dir.join("crs-setup.conf.example").display(),
            rules = dir.join("rules").display(),
        ),
    )
    .expect("main.conf");
    let file = Scratch::write(
        "real-crs",
        &json!({"crs": {"conf": main.to_str().expect("utf-8"), "tenants": ["t1"]}}).to_string(),
    );
    let podgate = Podgate::start_with_env(&[("WAF_RULESETS_FILE", file.text())]).await;
    let upstream = HeadUpstream::start().await;
    let guarded = with_middleware(
        app("a", &["a.test"], &[serving("r1", upstream.addr)]),
        "waf",
        "waf",
        json!({"ruleset": "crs"}),
    );
    assert_eq!(
        podgate.push_snapshot(&snapshot(1, &[guarded])).await.status,
        200
    );

    let plain = podgate
        .get_with_headers(
            "a.test",
            "/",
            &[("User-Agent", "Mozilla/5.0"), ("Accept", "text/html")],
        )
        .await;
    assert_eq!(plain.status, 200, "{plain:?}");
    let blocked = podgate
        .get_with_headers(
            "a.test",
            "/?id=1'%20OR%20'1'='1",
            &[("User-Agent", "Mozilla/5.0"), ("Accept", "text/html")],
        )
        .await;
    assert_eq!(blocked.status, 403, "{blocked:?}");
    std::fs::remove_dir_all(&work).expect("clean up");
}
