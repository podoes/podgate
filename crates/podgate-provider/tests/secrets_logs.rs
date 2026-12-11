//! Reading secrets never logs a value, the token, or what a store answered.
//!
//! This test has its own binary: it captures logs with a thread-local subscriber, and `tracing`
//! caches a callsite as disabled for the whole process when another test thread reaches it first
//! with no subscriber, which would drop the lines it asserts.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};

use common::ca::scratch;
use common::config;
use common::http_endpoint::{FakeHttp, Reply};
use podgate_provider::source::State;
use podgate_provider::{Merger, UpstreamPolicy};
use serde_json::json;

const SECRET: &str = "s3cr3t-value-5d1c9e0a";
const TOKEN: &str = "hvs.t0ken-7b3f21c8";

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("lock").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[tokio::test]
async fn no_log_line_and_no_finding_holds_a_value() {
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(capture.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let dir = scratch("secrets-logs");
    std::fs::create_dir_all(dir.join("files/a")).expect("dir");
    std::fs::write(dir.join("files/a/ok"), SECRET).expect("file");
    std::fs::write(
        dir.join("files/a/big"),
        format!("{SECRET}{}", "x".repeat(1024 * 1024)),
    )
    .expect("file");
    std::fs::write(dir.join("token"), TOKEN).expect("token");

    let fake = FakeHttp::start().await;
    fake.set("/v1/secret/data/ok", http_json(&json!({ "k": SECRET })));
    fake.set(
        "/v1/secret/data/forbidden",
        Reply::json(json!({ "errors": [format!("permission denied for {SECRET}")] }).to_string())
            .header("x-echo", SECRET),
    );
    fake.set(
        "/v1/secret/data/nested",
        http_json(&json!({ "k": { "inner": SECRET } })),
    );
    fake.set(
        "/v1/secret/data/garbage",
        Reply::json(format!("not json {SECRET}")),
    );

    let text = format!(
        r#"
[[tenant]]
id = "team-7"
hosts = ["*.test"]

[[secret_store]]
name = "files"
type = "file"
directory = {files:?}
tenants = ["team-7"]

[[secret_store]]
name = "vault"
type = "vault"
address = {vault:?}
token_file = {token:?}
tenants = ["team-7"]

[[source]]
kind = "fake"
name = "one"
"#,
        files = dir.join("files").display().to_string(),
        vault = fake.origin(),
        token = dir.join("token").display().to_string(),
    );
    let merger = Merger::new(
        &config(Path::new("/nonexistent/admin.sock"), &text),
        UpstreamPolicy::builtin(),
    );
    let references = [
        "secret://files/a#ok",
        "secret://files/a#big",
        "secret://files/a#missing",
        "secret://vault/ok#k",
        "secret://vault/forbidden#k",
        "secret://vault/nested#k",
        "secret://vault/garbage#k",
        "secret://vault/absent#k",
        "secret://elsewhere/a#k",
    ];
    let apps: Vec<_> = references
        .iter()
        .enumerate()
        .map(|(at, reference)| {
            let mut app = common::app(
                "one",
                &format!("app{at}"),
                &[&format!("web{at}.test")],
                "http://10.0.0.5:8080",
            );
            let mut value = serde_json::to_value(&app.app).expect("app");
            value["middlewares"] = json!([{
                "name": "idp", "type": "oidc", "config": { "client_secret": reference }
            }]);
            app.app = serde_json::from_value(value).expect("app");
            common::AppExt::mapped(app, "team-7")
        })
        .collect();
    let states = || {
        BTreeMap::from([(
            Box::from("one"),
            State {
                apps: apps.clone(),
                certificates: Vec::new(),
            },
        )])
    };
    let first = merger.merge(&states(), &BTreeSet::new());
    merger.secrets().refresh().await;
    let merged = merger.merge(&states(), &BTreeSet::new());

    let logs = String::from_utf8(capture.0.lock().expect("lock").clone()).expect("UTF-8 logs");
    assert!(
        logs.contains("cannot read a secret"),
        "the failures are logged, or the test proves nothing: {logs}"
    );
    for hidden in [SECRET, TOKEN] {
        assert!(!logs.contains(hidden), "a log line holds {hidden}: {logs}");
        for finding in first.findings().iter().chain(merged.findings()) {
            assert!(
                !finding.message.contains(hidden),
                "a finding holds {hidden}: {finding:?}"
            );
        }
        assert!(
            !merged.redacted_body(1).contains(hidden),
            "print shows {hidden}"
        );
    }
    let ids: Vec<_> = merged.snapshot().apps.iter().map(|app| &*app.id).collect();
    assert_eq!(
        ids,
        ["one-app0", "one-app3"],
        "only the readable ones are in"
    );
}

fn http_json(value: &serde_json::Value) -> Reply {
    Reply::json(json!({ "data": { "data": value } }).to_string())
}
