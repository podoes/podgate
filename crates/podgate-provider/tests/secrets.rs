//! Secret references: the syntax, the configuration, the substitution in the merge, the two
//! stores, and the engine that pushes again when a value appears or changes.

use crate::common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use common::ca::scratch;
use common::etcd::Pki;
use common::http_endpoint::{FakeHttp, Reply};
use common::{AppExt, Harness, app, config};
use podgate_provider::secrets::{Malformed, Reference};
use podgate_provider::source::State;
use podgate_provider::{Config, Merged, Merger, SourceApp, UpstreamPolicy};
use serde_json::{Value, json};

const UP: &str = "http://10.0.0.5:8080";
const SECRET: &str = "s3cr3t-value-5d1c9e0a";

/// An app of tenant `tenant` with `reference` as the `client_secret` of an `oidc` middleware.
fn app_with_reference(local: &str, host: &str, tenant: &str, reference: &str) -> SourceApp {
    let mut source_app = app("one", local, &[host], UP).mapped(tenant);
    let mut value = serde_json::to_value(&source_app.app).expect("app");
    value["middlewares"] = json!([{
        "name": "idp", "type": "oidc", "config": { "client_secret": reference }
    }]);
    source_app.app = serde_json::from_value(value).expect("app with a middleware");
    source_app
}

fn write(dir: &Path, name: &str, content: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::create_dir_all(path.parent().expect("a parent")).expect("directory");
    std::fs::write(&path, content).expect("file");
    path
}

const TENANTS: &str = r#"
[[tenant]]
id = "team-7"
hosts = ["web.test", "web2.test"]

[[tenant]]
id = "team-9"
hosts = ["other.test"]
"#;

const SOURCE: &str = "\n[[source]]\nkind = \"fake\"\nname = \"one\"\n";

fn file_store(dir: &Path, tenants: &str) -> String {
    format!(
        "{TENANTS}\n[[secret_store]]\nname = \"files\"\ntype = \"file\"\ndirectory = {:?}\ntenants = {tenants}\n{SOURCE}",
        dir.display().to_string()
    )
}

fn merger(extra: &str) -> Merger {
    let config = config(Path::new("/nonexistent/admin.sock"), extra);
    Merger::new(&config, UpstreamPolicy::builtin())
}

fn merge(merger: &Merger, apps: Vec<SourceApp>) -> Merged {
    let states: BTreeMap<Box<str>, State> = BTreeMap::from([(
        Box::from("one"),
        State {
            apps,
            certificates: Vec::new(),
        },
    )]);
    merger.merge(&states, &BTreeSet::new())
}

fn codes(merged: &Merged) -> Vec<(&'static str, bool)> {
    merged
        .findings()
        .iter()
        .map(|finding| (finding.code, finding.dropped))
        .collect()
}

fn client_secret(merged: &Merged, app_id: &str) -> Option<String> {
    let snapshot = serde_json::to_value(merged.snapshot()).expect("snapshot");
    snapshot["apps"]
        .as_array()?
        .iter()
        .find(|app| app["id"] == app_id)?["middlewares"][0]["config"]["client_secret"]
        .as_str()
        .map(str::to_owned)
}

// ---- the reference ----------------------------------------------------------------------------

#[test]
fn a_reference_is_a_whole_string_of_store_path_and_key() {
    let parsed = Reference::parse("secret://vault-main/team/app#password")
        .expect("a reference")
        .expect("well formed");
    assert_eq!(
        (&*parsed.store, &*parsed.path, &*parsed.key),
        ("vault-main", "team/app", "password")
    );
    assert_eq!(parsed.to_string(), "secret://vault-main/team/app#password");
    assert!(Reference::parse("a plain string").is_none());
    assert!(Reference::parse("the secret://x/y#z in a sentence").is_none());
}

#[test]
fn a_malformed_reference_is_named_never_guessed() {
    for (text, why) in [
        ("secret://files/a/b", Malformed::NoKey),
        ("secret://files#k", Malformed::NoPath),
        ("secret://Files/a#k", Malformed::Store),
        ("secret:///a#k", Malformed::Store),
        ("secret://files/../etc#k", Malformed::Path),
        ("secret://files/a/../b#k", Malformed::Path),
        ("secret://files//a#k", Malformed::Path),
        ("secret://files/a/#k", Malformed::Path),
        ("secret://files/./a#k", Malformed::Path),
        ("secret://files/a b#k", Malformed::Path),
        ("secret://files/a#", Malformed::Key),
        ("secret://files/a#..", Malformed::Key),
        ("secret://files/a#k/x", Malformed::Key),
        ("secret://files/a#k#j", Malformed::Key),
    ] {
        assert_eq!(Reference::parse(text), Some(Err(why)), "{text}");
    }
    let long = "a".repeat(513);
    assert_eq!(
        Reference::parse(&format!("secret://files/{long}#k")),
        Some(Err(Malformed::Path))
    );
    let long_key = "k".repeat(129);
    assert_eq!(
        Reference::parse(&format!("secret://files/a#{long_key}")),
        Some(Err(Malformed::Key))
    );
}

// ---- the configuration ------------------------------------------------------------------------

fn parse(extra: &str) -> Result<Config, String> {
    Config::parse(&format!("admin_socket = \"/x.sock\"\n{extra}")).map_err(|err| err.to_string())
}

#[test]
fn the_configuration_names_the_field_it_refuses() {
    let vault = "[[secret_store]]\nname = \"v\"\ntype = \"vault\"\ntenants = [\"default\"]\n";
    for (extra, expect) in [
        (
            format!("{vault}address = \"https://vault.test:8200\"\ntoken_file = \"/t\"\nrefresh_secs = 9\n"),
            "secret_store[0].refresh_secs",
        ),
        (
            format!("{vault}address = \"https://vault.test:8200\"\ntoken_file = \"/t\"\nrefresh_secs = 86401\n"),
            "secret_store[0].refresh_secs",
        ),
        (
            format!("{vault}address = \"http://vault.test:8200\"\ntoken_file = \"/t\"\n"),
            "secret_store[0].address",
        ),
        (
            format!("{vault}address = \"http://user:pw@127.0.0.1:8200\"\ntoken_file = \"/t\"\n"),
            "secret_store[0].address",
        ),
        (
            format!("{vault}address = \"http://127.0.0.1:8200/v1\"\ntoken_file = \"/t\"\n"),
            "secret_store[0].address",
        ),
        (
            format!("{vault}address = \"http://127.0.0.1:8200\"\n"),
            "secret_store[0].token_file",
        ),
        (
            format!("{vault}address = \"http://127.0.0.1:8200\"\ntoken_file = \"/t\"\nmount = \"../x\"\n"),
            "secret_store[0].mount",
        ),
        (
            format!("{vault}address = \"http://127.0.0.1:8200\"\ntoken_file = \"/t\"\ndirectory = \"/d\"\n"),
            "secret_store[0].directory",
        ),
        (
            "[[secret_store]]\nname = \"f\"\ntype = \"file\"\ntenants = [\"default\"]\n".to_owned(),
            "secret_store[0].directory",
        ),
        (
            "[[secret_store]]\nname = \"f\"\ntype = \"file\"\ndirectory = \"/d\"\ntoken_file = \"/t\"\ntenants = [\"default\"]\n".to_owned(),
            "secret_store[0].token_file",
        ),
        (
            "[[secret_store]]\nname = \"f\"\ntype = \"file\"\ndirectory = \"/d\"\ntenants = [\"nobody\"]\n".to_owned(),
            "secret_store[0].tenants",
        ),
        (
            "[[secret_store]]\nname = \"f\"\ntype = \"file\"\ndirectory = \"/d\"\n".to_owned(),
            "secret_store[0].tenants",
        ),
        (
            "[[secret_store]]\nname = \"F\"\ntype = \"file\"\ndirectory = \"/d\"\ntenants = [\"default\"]\n".to_owned(),
            "secret_store[0].name",
        ),
        (
            "[[secret_store]]\nname = \"f\"\ntype = \"s3\"\ndirectory = \"/d\"\ntenants = [\"default\"]\n".to_owned(),
            "secret_store[0].type",
        ),
        (
            "[[secret_store]]\nname = \"f\"\ntype = \"file\"\ndirectory = \"/d\"\ntenants = [\"default\"]\n[[secret_store]]\nname = \"f\"\ntype = \"file\"\ndirectory = \"/e\"\ntenants = [\"default\"]\n".to_owned(),
            "secret_store[1].name",
        ),
    ] {
        let err = parse(&extra).expect_err(&extra);
        assert!(err.contains(expect), "{expect} not in {err:?} for\n{extra}");
    }
    let unknown = "[[secret_store]]\nname = \"f\"\ntype = \"file\"\ndirectory = \"/d\"\ntenants = [\"default\"]\nvalue = \"inline\"\n";
    assert!(parse(unknown).is_err(), "an inline value is an unknown key");
    let good = format!(
        "{vault}address = \"http://127.0.0.1:8200\"\ntoken_file = \"/t\"\nrefresh_secs = 10\n"
    );
    assert!(parse(&good).is_ok(), "{:?}", parse(&good).err());
}

// ---- the file store in the merge --------------------------------------------------------------

#[tokio::test]
async fn a_reference_is_replaced_by_the_value_the_store_holds() {
    let dir = scratch("secrets-replace");
    write(&dir, "team/app/password", &format!("{SECRET}\n"));
    let merger = merger(&file_store(&dir, "[\"team-7\"]"));
    let apps = || {
        vec![app_with_reference(
            "web",
            "web.test",
            "team-7",
            "secret://files/team/app#password",
        )]
    };

    let first = merge(&merger, apps());
    assert!(first.snapshot().apps.is_empty(), "no value yet");
    assert_eq!(codes(&first), [("secret_unavailable", true)]);
    assert!(merger.secrets().refresh().await, "the file is read");

    let merged = merge(&merger, apps());
    assert_eq!(codes(&merged), [], "{:?}", merged.findings());
    assert_eq!(
        client_secret(&merged, "one-web").as_deref(),
        Some(SECRET),
        "one trailing newline is not part of the value"
    );
    assert!(merged.body(1).contains(SECRET), "the snapshot carries it");
    let shown = merged.redacted_body(1);
    assert!(!shown.contains(SECRET), "print never shows it: {shown}");
    assert!(shown.contains("[redacted]"), "{shown}");
    assert!(
        !format!("{merged:?}").contains(SECRET),
        "Debug of a merge never shows it"
    );
}

#[tokio::test]
async fn only_the_tenants_a_store_lists_may_reference_it() {
    let dir = scratch("secrets-tenants");
    write(&dir, "a/k", SECRET);
    let merger = merger(&file_store(&dir, "[\"team-7\"]"));
    let reference = "secret://files/a#k";
    let apps = || {
        vec![
            app_with_reference("mine", "web.test", "team-7", reference),
            app_with_reference("theirs", "other.test", "team-9", reference),
            app_with_reference("nowhere", "web2.test", "team-7", "secret://missing/a#k"),
        ]
    };
    merge(&merger, apps());
    assert!(merger.secrets().refresh().await);
    let merged = merge(&merger, apps());
    assert_eq!(client_secret(&merged, "one-mine").as_deref(), Some(SECRET));
    assert_eq!(client_secret(&merged, "one-theirs"), None);
    assert_eq!(client_secret(&merged, "one-nowhere"), None);
    let mut found: Vec<_> = merged
        .findings()
        .iter()
        .map(|f| (f.code, &*f.object, f.dropped))
        .collect();
    found.sort_unstable();
    assert_eq!(
        found,
        [
            ("secret_forbidden", "nowhere", true),
            ("secret_forbidden", "theirs", true)
        ],
        "an unknown store and a foreign one read the same"
    );
    let messages: Vec<_> = merged.findings().iter().map(|f| &*f.message).collect();
    assert!(messages.iter().all(|m| !m.contains(SECRET)), "{messages:?}");
}

#[tokio::test]
async fn a_store_cannot_be_left_through_the_path_or_a_link() {
    let dir = scratch("secrets-escape");
    let outside = scratch("secrets-outside");
    write(&outside, "k", SECRET);
    write(&dir, "plain/k", "inside");
    std::os::unix::fs::symlink(&outside, dir.join("link")).expect("symlink");
    let merger = merger(&file_store(&dir, "[\"team-7\"]"));
    let apps = || {
        vec![
            app_with_reference("dots", "web.test", "team-7", "secret://files/../k#k"),
            app_with_reference("link", "web2.test", "team-7", "secret://files/link#k"),
        ]
    };
    let first = merge(&merger, apps());
    assert!(
        codes(&first).contains(&("secret_invalid", true)),
        "`..` is refused by the syntax: {:?}",
        first.findings()
    );
    assert!(
        !merger.secrets().refresh().await,
        "the link leads out of the directory"
    );
    let merged = merge(&merger, apps());
    assert!(merged.snapshot().apps.is_empty());
    assert!(!merged.body(1).contains(SECRET));
    let all: String = merged
        .findings()
        .iter()
        .map(|f| f.message.to_string())
        .collect();
    assert!(!all.contains(SECRET), "{all}");
}

#[tokio::test]
async fn a_failed_read_keeps_the_last_value() {
    let dir = scratch("secrets-keep");
    let file = write(&dir, "a/k", SECRET);
    let merger = merger(&file_store(&dir, "[\"team-7\"]"));
    let apps = || {
        vec![app_with_reference(
            "web",
            "web.test",
            "team-7",
            "secret://files/a#k",
        )]
    };
    merge(&merger, apps());
    assert!(merger.secrets().refresh().await);
    std::fs::remove_file(file).expect("remove");
    assert!(
        !merger.secrets().has_missing(),
        "a cached value is not missing"
    );
    merger.secrets().refresh().await;
    let merged = merge(&merger, apps());
    assert_eq!(client_secret(&merged, "one-web").as_deref(), Some(SECRET));
}

#[tokio::test]
async fn only_one_trailing_newline_is_not_part_of_the_value() {
    let dir = scratch("secrets-newlines");
    write(&dir, "a/k", "a\n\n");
    let merger = merger(&file_store(&dir, "[\"team-7\"]"));
    let apps = || {
        vec![app_with_reference(
            "web",
            "web.test",
            "team-7",
            "secret://files/a#k",
        )]
    };
    merge(&merger, apps());
    assert!(merger.secrets().refresh().await);
    let merged = merge(&merger, apps());
    assert_eq!(
        client_secret(&merged, "one-web").as_deref(),
        Some("a\n"),
        "the second newline belongs to the value"
    );
}

#[tokio::test]
async fn an_empty_or_oversized_file_is_no_value() {
    let dir = scratch("secrets-bounds");
    write(&dir, "a/empty", "\n");
    write(&dir, "a/big", &"x".repeat(1024 * 1024 + 1));
    write(&dir, "a/binary", "\u{0}");
    std::fs::write(dir.join("a/not-utf8"), [0xff_u8, 0xfe]).expect("file");
    let merger = merger(&file_store(&dir, "[\"team-7\"]"));
    let apps: Vec<SourceApp> = ["empty", "big", "not-utf8"]
        .iter()
        .enumerate()
        .map(|(at, key)| {
            app_with_reference(
                key,
                &format!("web{at}.test"),
                "team-7",
                &format!("secret://files/a#{key}"),
            )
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
    let _ = merger.merge(&states(), &BTreeSet::new());
    assert!(!merger.secrets().refresh().await);
    assert!(merger.secrets().has_missing());
}

// ---- the Vault store --------------------------------------------------------------------------

fn vault_tables(address: &str, token_file: &Path, extra: &str) -> String {
    format!(
        "{TENANTS}\n[[secret_store]]\nname = \"vault\"\ntype = \"vault\"\naddress = {address:?}\nmount = \"secret\"\ntoken_file = {:?}\ntenants = [\"team-7\"]\n{extra}",
        token_file.display().to_string()
    )
}

/// The same with the scripted source `one` declared, for tests that merge by hand.
fn vault_config(address: &str, token_file: &Path, extra: &str) -> String {
    format!("{}{SOURCE}", vault_tables(address, token_file, extra))
}

fn kv(data: &Value) -> Reply {
    Reply::json(json!({ "data": { "data": data, "metadata": { "version": 1 } } }).to_string())
}

#[tokio::test]
async fn vault_is_read_with_the_token_of_the_file() {
    let dir = scratch("secrets-vault");
    let token = write(&dir, "token", "hvs.the-token\n");
    let fake = FakeHttp::start().await;
    fake.set(
        "/v1/secret/data/team/app",
        kv(&json!({ "password": SECRET, "other": "x", "number": 5 })),
    );
    let merger = merger(&vault_config(&fake.origin(), &token, ""));
    let apps = || {
        vec![
            app_with_reference(
                "web",
                "web.test",
                "team-7",
                "secret://vault/team/app#password",
            ),
            app_with_reference(
                "num",
                "web2.test",
                "team-7",
                "secret://vault/team/app#number",
            ),
        ]
    };
    merge(&merger, apps());
    assert!(
        !merger.secrets().refresh().await,
        "`number` is not a string"
    );
    let merged = merge(&merger, apps());
    assert_eq!(client_secret(&merged, "one-web").as_deref(), Some(SECRET));
    assert_eq!(client_secret(&merged, "one-num"), None);

    let seen = fake.requests();
    assert_eq!(seen.len(), 1, "one GET for every key of a path: {seen:?}");
    assert_eq!(seen[0].path, "/v1/secret/data/team/app");
    assert_eq!(
        seen[0].headers.get("x-vault-token").map(String::as_str),
        Some("hvs.the-token"),
        "the token is read from the file and trimmed"
    );
}

#[tokio::test]
async fn vault_failures_leave_the_app_out_and_say_nothing_of_the_value() {
    let dir = scratch("secrets-vault-fail");
    let token = write(&dir, "token", "hvs.t");
    let fake = FakeHttp::start().await;
    let merger = merger(&vault_config(&fake.origin(), &token, ""));
    let apps = || {
        vec![app_with_reference(
            "web",
            "web.test",
            "team-7",
            "secret://vault/p#k",
        )]
    };
    for reply in [
        Reply::status(404),
        Reply::status(403),
        Reply::status(500),
        Reply::json("not json"),
        Reply::json(r#"{"data":{}}"#),
        Reply::json(r#"{"data":{"data":{"other":"v"}}}"#),
        Reply::json(r#"{"data":{"data":{"k":""}}}"#),
        Reply::dropped(),
    ] {
        fake.set("/v1/secret/data/p", reply);
        merge(&merger, apps());
        assert!(!merger.secrets().refresh().await);
        let merged = merge(&merger, apps());
        assert!(merged.snapshot().apps.is_empty());
        assert_eq!(codes(&merged), [("secret_unavailable", true)]);
    }
    let empty = scratch("secrets-vault-no-token").join("absent");
    let merger = self::merger(&vault_config(&fake.origin(), &empty, ""));
    merge(&merger, apps());
    assert!(!merger.secrets().refresh().await, "no token file, no value");
}

#[tokio::test]
async fn vault_an_answer_over_1_mib_leaves_the_app_out() {
    let dir = scratch("secrets-vault-big");
    let token = write(&dir, "token", "hvs.t");
    let fake = FakeHttp::start().await;
    // Both answers are the same valid document with the key asked for; only the padding differs.
    fake.set(
        "/v1/secret/data/small",
        kv(&json!({ "k": SECRET, "pad": "x".repeat(1024 * 1024 - 4096) })),
    );
    fake.set(
        "/v1/secret/data/big",
        kv(&json!({ "k": SECRET, "pad": "x".repeat(1024 * 1024 + 4096) })),
    );
    let merger = merger(&vault_config(&fake.origin(), &token, ""));
    let apps = || {
        vec![
            app_with_reference("small", "web.test", "team-7", "secret://vault/small#k"),
            app_with_reference("big", "web2.test", "team-7", "secret://vault/big#k"),
        ]
    };
    merge(&merger, apps());
    assert!(
        !merger.secrets().refresh().await,
        "the answer over 1 MiB is no value, so one read failed"
    );
    let merged = merge(&merger, apps());
    assert_eq!(
        client_secret(&merged, "one-small").as_deref(),
        Some(SECRET),
        "an answer just under 1 MiB is read"
    );
    assert_eq!(
        client_secret(&merged, "one-big"),
        None,
        "an answer over 1 MiB is no value"
    );
    assert_eq!(
        codes(&merged),
        [("secret_unavailable", true)],
        "{:?}",
        merged.findings()
    );
}

#[tokio::test]
async fn vault_over_tls_is_checked_against_the_ca_of_the_store() {
    let dir = scratch("secrets-vault-tls");
    let token = write(&dir, "token", "hvs.t");
    let pki = Pki::new();
    let ca = write(&dir, "ca.pem", &pki.ca_pem);
    let other = Pki::new();
    let wrong_ca = write(&dir, "wrong-ca.pem", &other.ca_pem);
    let fake = FakeHttp::start_tls(&pki, false).await;
    fake.set("/v1/secret/data/p", kv(&json!({ "k": SECRET })));
    let apps = || {
        vec![app_with_reference(
            "web",
            "web.test",
            "team-7",
            "secret://vault/p#k",
        )]
    };

    let trusted = merger(&vault_config(
        &fake.origin(),
        &token,
        &format!("ca_file = {:?}\n", ca.display().to_string()),
    ));
    merge(&trusted, apps());
    assert!(trusted.secrets().refresh().await);
    assert_eq!(
        client_secret(&merge(&trusted, apps()), "one-web").as_deref(),
        Some(SECRET)
    );
    assert_eq!(fake.requests().len(), 1);

    let distrusting = merger(&vault_config(
        &fake.origin(),
        &token,
        &format!("ca_file = {:?}\n", wrong_ca.display().to_string()),
    ));
    merge(&distrusting, apps());
    assert!(!distrusting.secrets().refresh().await);
    assert_eq!(
        fake.requests().len(),
        1,
        "the token is never sent to a server the CA does not vouch for"
    );
}

// ---- the engine -------------------------------------------------------------------------------

#[tokio::test]
async fn an_app_arrives_when_its_value_does_and_follows_a_rotation() {
    let dir = scratch("secrets-engine");
    let token = write(&dir, "token", "hvs.t");
    let fake = FakeHttp::start().await;
    let mut harness = Harness::start(&vault_tables(&fake.origin(), &token, ""), &["one"]);
    harness.source("one").apps(vec![app_with_reference(
        "web",
        "web.test",
        "team-7",
        "secret://vault/p#k",
    )]);
    let status = harness
        .wait_status("the app is reported unavailable", |status| {
            status
                .findings
                .iter()
                .any(|finding| finding.code == "secret_unavailable")
        })
        .await;
    assert!(status.findings.iter().all(|f| f.dropped));
    assert!(
        harness
            .admin
            .puts()
            .iter()
            .all(|put| !common::app_ids(&put.body).contains(&"one-web".to_owned())),
        "an app whose secret is missing is not pushed"
    );

    fake.set("/v1/secret/data/p", kv(&json!({ "k": SECRET })));
    let puts = harness
        .admin
        .wait_puts("the app arrives with its value", |puts| {
            puts.iter().any(|put| put.body.to_string().contains(SECRET))
        })
        .await;
    let last = puts.last().expect("a push");
    assert_eq!(common::app_ids(&last.body), ["one-web"]);

    let rotated = "r0tated-value-9b2e61f4";
    fake.set("/v1/secret/data/p", kv(&json!({ "k": rotated })));
    let puts = harness
        .admin
        .wait_puts("the new value is pushed", |puts| {
            puts.iter()
                .any(|put| put.body.to_string().contains(rotated))
        })
        .await;
    assert!(
        !puts
            .last()
            .expect("a push")
            .body
            .to_string()
            .contains(SECRET),
        "the old value is gone from the latest snapshot"
    );
    harness.stop().await.expect("the engine stops cleanly");
}

/// A source that sends one state and then waits for ever.
struct Once(Vec<SourceApp>);

impl podgate_provider::source::Source for Once {
    fn name(&self) -> &str {
        "one"
    }

    async fn run(self, updates: tokio::sync::mpsc::Sender<podgate_provider::source::Update>) {
        let state = podgate_provider::source::Update::state("one", self.0, Vec::new());
        let _ = updates.send(state).await;
        std::future::pending::<()>().await;
    }
}

/// `check` and `print` take one pass over the sources and stop: the merge only learns that a
/// reference is wanted, so the pass reads the stores and merges again. Without that the answer
/// is always `secret_unavailable` and the app is missing.
#[tokio::test]
async fn the_first_pass_reads_the_stores_and_keeps_the_app_without_showing_the_value() {
    let dir = scratch("secrets-first-pass");
    let token = write(&dir, "token", "hvs.the-token\n");
    let fake = FakeHttp::start().await;
    fake.set(
        "/v1/secret/data/team/app",
        kv(&json!({ "password": SECRET })),
    );
    let config = config(
        Path::new("/nonexistent/admin.sock"),
        &vault_config(&fake.origin(), &token, ""),
    );
    let mut engine = podgate_provider::Engine::new(config, UpstreamPolicy::builtin())
        .with_tuning(common::fast_tuning());
    engine
        .add_source(Once(vec![app_with_reference(
            "web",
            "web.test",
            "team-7",
            "secret://vault/team/app#password",
        )]))
        .expect("registered");
    let merged = engine
        .first_pass(std::time::Duration::from_secs(10))
        .await
        .expect("the pass finishes");

    assert_eq!(codes(&merged), Vec::<(&str, bool)>::new(), "no finding");
    assert_eq!(
        client_secret(&merged, "one-web").as_deref(),
        Some(SECRET),
        "the app is in, with the value the store holds"
    );
    let shown = merged.redacted_body(1);
    assert!(
        shown.contains("one-web"),
        "the app is in what `print` shows"
    );
    assert!(
        !shown.contains(SECRET),
        "the value is in a field no fixed list of secrets names: {shown}"
    );
    assert!(shown.contains("[redacted]"), "{shown}");
}
