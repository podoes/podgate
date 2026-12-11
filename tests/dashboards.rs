//! The shipped Grafana dashboard and Prometheus alerts name only metrics the daemon renders. A
//! metric that is renamed or dropped fails here, instead of leaving a panel or an alert that
//! never has data.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const FILES: [&str; 2] = [
    "deploy/grafana/podgate.json",
    "deploy/prometheus/alerts.yml",
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Every `podgate_` metric name in `text`, with a histogram's `_bucket`, `_sum` and `_count`
/// stripped.
fn metrics_in(text: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut at = 0;
    while let Some(found) = text[at..].find("podgate_") {
        let start = at + found;
        let before_ok =
            start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        let mut end = start;
        while end < bytes.len()
            && (bytes[end].is_ascii_lowercase()
                || bytes[end].is_ascii_digit()
                || bytes[end] == b'_')
        {
            end += 1;
        }
        if before_ok {
            let mut name = &text[start..end];
            for suffix in ["_bucket", "_sum", "_count"] {
                if let Some(base) = name.strip_suffix(suffix) {
                    name = base;
                    break;
                }
            }
            names.insert(name.to_owned());
        }
        at = end;
    }
    names
}

fn sources(dir: &Path, out: &mut String) {
    for entry in fs::read_dir(dir).expect("read the source directory") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push_str(&fs::read_to_string(&path).expect("read a source file"));
        }
    }
}

#[test]
fn every_metric_the_dashboard_and_alerts_use_is_rendered() {
    let mut source = String::new();
    sources(&root().join("src"), &mut source);
    let mut checked = 0;
    for file in FILES {
        let text = fs::read_to_string(root().join(file)).expect("read the shipped file");
        let names = metrics_in(&text);
        assert!(!names.is_empty(), "{file} names no podgate metric");
        for name in names {
            assert!(
                source.contains(&format!("\"{name}\""))
                    || source.contains(&format!("\"# HELP {name} ")),
                "{file} uses `{name}`, which no string literal under src/ renders"
            );
            checked += 1;
        }
    }
    assert!(checked >= 12, "only {checked} metric names were found");
}

#[test]
fn the_dashboard_is_importable_json_with_its_inputs() {
    let text = fs::read_to_string(root().join(FILES[0])).expect("read the dashboard");
    let dashboard: serde_json::Value = serde_json::from_str(&text).expect("the dashboard is JSON");
    assert_eq!(dashboard["__inputs"][0]["name"], "DS_PROMETHEUS");
    assert_eq!(
        dashboard["templating"]["list"][0]["definition"],
        "label_values(podgate_router_requests_total, app)"
    );
    let panels = dashboard["panels"].as_array().expect("panels");
    let ids: BTreeSet<u64> = panels
        .iter()
        .map(|panel| panel["id"].as_u64().expect("panel id"))
        .collect();
    assert_eq!(ids.len(), panels.len(), "panel ids are unique");
}
