//! `AI_CREDENTIALS_FILE`: the provider keys an `ai_gateway` may name, read once at startup.
//!
//! ```json
//! { "anthropic-prod": { "key_file": "/run/secrets/anthropic", "tenants": ["team-7"] } }
//! ```
//!
//! The key never enters a snapshot. A snapshot names an entry, and only one that lists the app's
//! tenant, so a tenant cannot read another tenant's key or send its own to a provider. The file
//! holds one key; one trailing newline is not part of it.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::Value;

use crate::middleware::secret::Secret;

/// The most entries.
const MAX_CREDENTIALS: usize = 1024;

/// The most tenants one entry may list.
const MAX_TENANTS: usize = 4096;

/// The longest name.
const MAX_NAME: usize = 64;

/// The most bytes of a key, after the trailing newline.
const MAX_KEY: usize = 4096;

/// Why `AI_CREDENTIALS_FILE` cannot be used.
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
    #[error("credential {name:?}: {reason}")]
    Credential {
        /// The entry's name.
        name: Box<str>,
        /// What is wrong, naming the field.
        reason: Box<str>,
    },
}

fn bad(name: &str, reason: impl Into<Box<str>>) -> LoadError {
    LoadError::Credential {
        name: name.into(),
        reason: reason.into(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    key_file: String,
    tenants: Vec<String>,
}

/// One credential the operator declared.
#[derive(Debug)]
pub(crate) struct Entry {
    key: Secret,
    tenants: Box<[Box<str>]>,
}

impl Entry {
    /// The key.
    pub(crate) fn key(&self) -> &Secret {
        &self.key
    }

    /// Whether `tenant` may name this credential.
    pub(crate) fn allows(&self, tenant: &str) -> bool {
        self.tenants.iter().any(|listed| &**listed == tenant)
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

/// The key of `text`: one trailing newline removed, then 1 to 4096 visible ASCII bytes, so it can
/// travel in a header.
fn key_of(text: &str) -> Result<&str, String> {
    let key = text.strip_suffix('\n').unwrap_or(text);
    let key = key.strip_suffix('\r').unwrap_or(key);
    if key.is_empty() || key.len() > MAX_KEY {
        return Err(format!("the key is 1 to {MAX_KEY} bytes"));
    }
    if !key
        .bytes()
        .all(|byte| byte.is_ascii_graphic() || byte == b' ')
    {
        return Err("the key holds a byte that cannot travel in a header".to_owned());
    }
    Ok(key)
}

/// The credentials an `ai_gateway` may name (`AI_CREDENTIALS_FILE`). Cheap to clone.
#[derive(Debug, Clone, Default)]
pub struct Credentials(Arc<BTreeMap<Box<str>, Entry>>);

impl Credentials {
    /// Reads and validates the file at `path`, and the key file of every entry.
    ///
    /// # Errors
    ///
    /// [`LoadError`] when the file cannot be read, is not a JSON object, has more than 1024
    /// entries, or an entry has a bad name, tenant list or key file.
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
        if raw.len() > MAX_CREDENTIALS {
            return Err(bad("*", format!("more than {MAX_CREDENTIALS} entries")));
        }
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
            let content = std::fs::read_to_string(&file.key_file).map_err(|err| {
                bad(
                    &name,
                    format!(
                        "`key_file` {}: cannot read it ({})",
                        file.key_file,
                        err.kind()
                    ),
                )
            })?;
            let key = key_of(&content)
                .map_err(|why| bad(&name, format!("`key_file` {}: {why}", file.key_file)))?;
            entries.insert(
                Box::from(name.as_str()),
                Entry {
                    key: Secret::new(key),
                    tenants: file.tenants.into_iter().map(Into::into).collect(),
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

#[cfg(test)]
mod test {
    use super::*;

    fn key_file(name: &str, content: &[u8]) -> String {
        let path = std::env::temp_dir().join(format!(
            "podgate-ai-credentials-{}-{name}",
            std::process::id()
        ));
        std::fs::write(&path, content).expect("write the key");
        path.display().to_string()
    }

    fn reason(text: &str) -> String {
        Credentials::parse(text).expect_err("refused").to_string()
    }

    #[test]
    fn ai_credentials_file_accepts_an_entry_and_trims_one_newline() {
        let path = key_file("ok", b"sk-test-123\n");
        let credentials = Credentials::parse(&format!(
            r#"{{"prod": {{"key_file": {path:?}, "tenants": ["acme"]}}}}"#
        ))
        .expect("parsed");
        let entry = credentials.get("prod").expect("entry");
        assert_eq!(entry.key().expose(), "sk-test-123");
        assert!(entry.allows("acme") && !entry.allows("globex"));
        assert!(credentials.get("other").is_none());
        assert!(
            !format!("{credentials:?}").contains("sk-test-123"),
            "Debug never shows a key"
        );
    }

    #[test]
    fn ai_credentials_file_refuses_each_wrong_field_naming_it() {
        let empty = key_file("empty", b"\n");
        let binary = key_file("binary", b"sk-\xff\xfe");
        let long = key_file("long", "k".repeat(4097).as_bytes());
        assert!(reason(r#"{"Bad": {"key_file": "/x", "tenants": ["a"]}}"#).contains("name"));
        assert!(reason(r#"{"a": {"key_file": "/x"}}"#).contains("tenants"));
        assert!(reason(r#"{"a": {"key_file": "/x", "tenants": []}}"#).contains("`tenants`"));
        assert!(
            reason(r#"{"a": {"key_file": "/x", "tenants": ["a"], "key": "inline"}}"#)
                .contains("unknown field")
        );
        assert!(
            reason(r#"{"a": {"key_file": "/nonexistent/key", "tenants": ["a"]}}"#)
                .contains("/nonexistent/key")
        );
        for path in [empty, binary, long] {
            let why = reason(&format!(
                r#"{{"a": {{"key_file": {path:?}, "tenants": ["a"]}}}}"#
            ));
            assert!(why.contains("`key_file`"), "{why}");
        }
    }
}
