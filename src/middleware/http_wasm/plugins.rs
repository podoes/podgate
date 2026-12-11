//! `HTTP_WASM_PLUGINS_FILE`: the Traefik WASM plugins an `http_wasm` middleware may name, read
//! and compiled once at startup.
//!
//! ```json
//! { "demo": { "path": "/etc/podgate/wasm/demo.wasm", "tenants": ["team-7"],
//!             "fuel": 50000000, "max_memory_bytes": 16777216 } }
//! ```
//!
//! A snapshot names an entry and may only name one that lists its tenant, so a tenant cannot
//! upload code: the operator reviews every module. A module that is not valid WebAssembly, lacks
//! an export the http-wasm ABI needs, imports a function podgate does not provide, or declares
//! more memory than its limit stops startup, and the reason names the entry and the module.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::Value;

use crate::wasm::http_handler::{Compiler, Plugin};

/// The most entries.
const MAX_PLUGINS: usize = 256;

/// The most tenants one entry may list.
const MAX_TENANTS: usize = 4096;

/// The longest name.
const MAX_NAME: usize = 64;

/// The largest module file, in bytes.
const MAX_MODULE: u64 = 32 * 1024 * 1024;

/// Instructions one request may execute, when the entry does not say.
const DEFAULT_FUEL: u64 = 50_000_000;

/// The most fuel an entry may grant.
const MAX_FUEL: u64 = 10_000_000_000;

/// Linear memory one request may hold, when the entry does not say.
const DEFAULT_MAX_MEMORY: u64 = 16 * 1024 * 1024;

/// The bounds of `max_memory_bytes`.
const MIN_MEMORY: u64 = 64 * 1024;
const MAX_MEMORY: u64 = 256 * 1024 * 1024;

/// Why `HTTP_WASM_PLUGINS_FILE` cannot be used.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LoadError {
    /// The file cannot be read.
    #[error("cannot read {path}: {source}")]
    Read {
        /// The file.
        path: String,
        /// The cause.
        source: std::io::Error,
    },
    /// The file is not a JSON object of entries.
    #[error("{0}")]
    Parse(serde_json::Error),
    /// One entry is wrong.
    #[error("plugin {name:?}: {reason}")]
    Plugin {
        /// The entry's name.
        name: Box<str>,
        /// What is wrong, naming the field or the module.
        reason: Box<str>,
    },
}

fn bad(name: &str, reason: impl Into<Box<str>>) -> LoadError {
    LoadError::Plugin {
        name: name.into(),
        reason: reason.into(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    path: String,
    tenants: Vec<String>,
    fuel: Option<u64>,
    max_memory_bytes: Option<u64>,
}

/// One plugin the operator declared, compiled.
#[derive(Debug)]
pub(crate) struct Entry {
    tenants: Box<[Box<str>]>,
    plugin: Arc<Plugin>,
}

impl Entry {
    /// Whether `tenant` may name this plugin.
    pub(crate) fn allows(&self, tenant: &str) -> bool {
        self.tenants.iter().any(|listed| &**listed == tenant)
    }

    /// The compiled module.
    pub(crate) fn plugin(&self) -> &Arc<Plugin> {
        &self.plugin
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

/// The plugins an `http_wasm` may name (`HTTP_WASM_PLUGINS_FILE`). Cheap to clone.
#[derive(Debug, Clone, Default)]
pub struct Plugins(Arc<BTreeMap<Box<str>, Entry>>);

impl Plugins {
    /// Reads the file at `path`, then reads and compiles the module of every entry. Nothing is
    /// run.
    ///
    /// # Errors
    ///
    /// [`LoadError`] when the file cannot be read, is not a JSON object, has more than 256
    /// entries, or an entry has a bad name, tenant list or limit, or a module that cannot be
    /// read or compiled.
    pub fn load(path: &Path) -> Result<Self, LoadError> {
        let text = std::fs::read_to_string(path).map_err(|source| LoadError::Read {
            path: path.display().to_string(),
            source,
        })?;
        Self::parse(&text)
    }

    /// [`Self::load`] over the text of the file.
    ///
    /// # Errors
    ///
    /// As [`Self::load`], but the file.
    pub fn parse(text: &str) -> Result<Self, LoadError> {
        let raw: BTreeMap<String, Value> = serde_json::from_str(text).map_err(LoadError::Parse)?;
        if raw.len() > MAX_PLUGINS {
            return Err(bad("*", format!("more than {MAX_PLUGINS} entries")));
        }
        let compiler = if raw.is_empty() {
            None
        } else {
            Some(Compiler::new().map_err(|err| bad("*", err.to_string()))?)
        };
        let mut entries = BTreeMap::new();
        for (name, value) in raw {
            if !valid_name(&name) {
                return Err(bad(
                    &name,
                    format!("the name is 1 to {MAX_NAME} bytes of a-z, 0-9, `_` and `-`"),
                ));
            }
            let file: File =
                serde_json::from_value(value).map_err(|err| bad(&name, err.to_string()))?;
            if file.tenants.is_empty() || file.tenants.len() > MAX_TENANTS {
                return Err(bad(
                    &name,
                    format!("`tenants` lists 1 to {MAX_TENANTS} tenant ids"),
                ));
            }
            if file.tenants.iter().any(String::is_empty) {
                return Err(bad(&name, "`tenants` has an empty tenant id"));
            }
            let fuel = file.fuel.unwrap_or(DEFAULT_FUEL);
            if !(1..=MAX_FUEL).contains(&fuel) {
                return Err(bad(&name, format!("`fuel` is in 1..={MAX_FUEL}")));
            }
            let memory = file.max_memory_bytes.unwrap_or(DEFAULT_MAX_MEMORY);
            if !(MIN_MEMORY..=MAX_MEMORY).contains(&memory) {
                return Err(bad(
                    &name,
                    format!("`max_memory_bytes` is in {MIN_MEMORY}..={MAX_MEMORY}"),
                ));
            }
            let wasm = read_module(&file.path).map_err(|why| bad(&name, why))?;
            let compiler = compiler
                .as_ref()
                .ok_or_else(|| bad(&name, "the engine did not start"))?;
            let plugin = compiler
                .compile(&wasm, fuel, memory)
                .map_err(|why| bad(&name, format!("module {}: {why}", file.path)))?;
            entries.insert(
                Box::from(name.as_str()),
                Entry {
                    tenants: file.tenants.into_iter().map(Into::into).collect(),
                    plugin: Arc::new(plugin),
                },
            );
        }
        Ok(Self(Arc::new(entries)))
    }

    /// The entry called `name`.
    pub(crate) fn get(&self, name: &str) -> Option<&Entry> {
        self.0.get(name)
    }
}

/// The bytes of the module at `path`, which must be a file of at most 32 MiB.
fn read_module(path: &str) -> Result<Vec<u8>, String> {
    let meta = std::fs::metadata(path)
        .map_err(|err| format!("`path` {path}: cannot read it ({})", err.kind()))?;
    if !meta.is_file() || meta.len() > MAX_MODULE {
        return Err(format!(
            "`path` {path}: not a file of at most {MAX_MODULE} bytes"
        ));
    }
    std::fs::read(path).map_err(|err| format!("`path` {path}: cannot read it ({})", err.kind()))
}

#[cfg(test)]
mod test {
    use super::*;

    const PASS: &str = r#"(module
        (memory (export "memory") 1)
        (func (export "handle_request") (result i64) (i64.const 1)))"#;

    fn module(name: &str, wat: &str) -> String {
        let path = std::env::temp_dir().join(format!(
            "podgate-http-wasm-{}-{name}.wasm",
            std::process::id()
        ));
        std::fs::write(&path, wat::parse_str(wat).expect("wat")).expect("write the module");
        path.display().to_string()
    }

    fn reason(text: &str) -> String {
        Plugins::parse(text).expect_err("refused").to_string()
    }

    #[test]
    fn http_wasm_plugins_file_accepts_an_entry() {
        let path = module("ok", PASS);
        let plugins = Plugins::parse(&format!(
            r#"{{"demo": {{"path": {path:?}, "tenants": ["acme"]}}}}"#
        ))
        .expect("parsed");
        let entry = plugins.get("demo").expect("entry");
        assert!(entry.allows("acme") && !entry.allows("globex"));
        assert_eq!(entry.plugin().max_memory(), DEFAULT_MAX_MEMORY);
        assert!(plugins.get("other").is_none());
        assert!(Plugins::parse("{}").expect("empty").get("x").is_none());
    }

    #[test]
    fn http_wasm_plugins_file_refuses_each_wrong_field_naming_it() {
        let ok = module("fields", PASS);
        let unknown = module(
            "unknown",
            r#"(module
            (import "http_handler" "get_remote_secret" (func))
            (memory (export "memory") 1)
            (func (export "handle_request") (result i64) (i64.const 1)))"#,
        );
        let big = module(
            "big",
            r#"(module (memory (export "memory") 2)
            (func (export "handle_request") (result i64) (i64.const 1)))"#,
        );
        let cases: [(String, &str); 10] = [
            ("[]".into(), "invalid type"),
            (
                format!(r#"{{"Bad Name": {{"path": {ok:?}, "tenants": ["a"]}}}}"#),
                "name",
            ),
            (format!(r#"{{"a": {{"path": {ok:?}}}}}"#), "tenants"),
            (
                format!(r#"{{"a": {{"path": {ok:?}, "tenants": []}}}}"#),
                "`tenants`",
            ),
            (
                format!(r#"{{"a": {{"path": {ok:?}, "tenants": ["a"], "nope": 1}}}}"#),
                "nope",
            ),
            (
                format!(r#"{{"a": {{"path": {ok:?}, "tenants": ["a"], "fuel": 0}}}}"#),
                "`fuel`",
            ),
            (
                format!(r#"{{"a": {{"path": {ok:?}, "tenants": ["a"], "max_memory_bytes": 1}}}}"#),
                "`max_memory_bytes`",
            ),
            (
                r#"{"a": {"path": "/nonexistent/p.wasm", "tenants": ["a"]}}"#.into(),
                "/nonexistent/p.wasm",
            ),
            (
                format!(r#"{{"a": {{"path": {unknown:?}, "tenants": ["a"]}}}}"#),
                "get_remote_secret",
            ),
            (
                format!(
                    r#"{{"a": {{"path": {big:?}, "tenants": ["a"], "max_memory_bytes": 65536}}}}"#
                ),
                "initial memory",
            ),
        ];
        for (text, field) in cases {
            let why = reason(&text);
            assert!(why.contains(field), "{text}: {why}");
        }
    }
}
