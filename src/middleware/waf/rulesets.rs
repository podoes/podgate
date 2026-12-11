//! `WAF_RULESETS_FILE`: the rule sets a `waf` middleware may name, loaded once at startup.
//!
//! ```json
//! { "crs": { "conf": "/etc/podgate/waf/crs/main.conf", "tenants": ["team-7"] } }
//! ```
//!
//! Each `conf` is a ModSecurity configuration (SecLang) that the pure Rust engine
//! (`zentinel-modsec`) loads whole, `Include`s and all. The operator owns it: the engine switch
//! (`SecRuleEngine`), the paranoia level, the anomaly threshold and every rule exclusion live
//! there. A snapshot only names a rule set, and only one that lists the app's tenant, so a tenant
//! can neither load rules of its own nor remove one.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::Value;
use zentinel_modsec::ModSecurity;

/// The most rule sets.
const MAX_RULESETS: usize = 64;

/// The most tenants one entry may list.
const MAX_TENANTS: usize = 1024;

/// The longest rule set name.
const MAX_NAME: usize = 64;

/// Why `WAF_RULESETS_FILE` cannot be used.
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
    /// One entry is wrong, or its configuration does not load.
    #[error("rule set {name:?}: {reason}")]
    Ruleset {
        /// The entry's name.
        name: Box<str>,
        /// What is wrong, naming the field.
        reason: Box<str>,
    },
}

fn bad(name: &str, reason: impl Into<Box<str>>) -> LoadError {
    LoadError::Ruleset {
        name: name.into(),
        reason: reason.into(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    conf: String,
    tenants: Vec<String>,
}

/// One rule set the operator declared.
pub(crate) struct Entry {
    engine: Arc<ModSecurity>,
    tenants: Box<[Box<str>]>,
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entry")
            .field("rules", &self.engine.rule_count())
            .field("tenants", &self.tenants.len())
            .finish()
    }
}

impl Entry {
    /// The loaded rules.
    pub(crate) fn engine(&self) -> &Arc<ModSecurity> {
        &self.engine
    }

    /// Whether `tenant` may name this rule set.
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

/// The rule sets a `waf` may name (`WAF_RULESETS_FILE`). Cheap to clone.
#[derive(Debug, Clone, Default)]
pub struct Rulesets(Arc<BTreeMap<Box<str>, Entry>>);

impl Rulesets {
    /// Reads and validates the file at `path`, loading every configuration it names.
    ///
    /// # Errors
    ///
    /// [`LoadError`] when the file cannot be read, is not a JSON object, has more than 64
    /// entries, an entry has a bad name or tenant list, or a configuration does not load.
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
        if raw.len() > MAX_RULESETS {
            return Err(bad("*", format!("more than {MAX_RULESETS} entries")));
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
            if file.conf.is_empty() {
                return Err(bad(&name, "`conf` is empty"));
            }
            let engine = ModSecurity::from_file(&file.conf)
                .map_err(|err| bad(&name, format!("`conf` {}: {err}", file.conf)))?;
            entries.insert(
                Box::from(name.as_str()),
                Entry {
                    engine: Arc::new(engine),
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

    fn conf(rules: &str) -> String {
        let path = std::env::temp_dir().join(format!(
            "podgate-waf-{}-{:x}.conf",
            std::process::id(),
            rules.len() ^ rules.bytes().map(usize::from).sum::<usize>()
        ));
        std::fs::write(&path, rules).expect("write the rules");
        path.display().to_string()
    }

    fn reason(text: &str) -> String {
        Rulesets::parse(text).expect_err("refused").to_string()
    }

    #[test]
    fn waf_ruleset_file_accepts_an_entry_that_loads() {
        let path = conf(
            "SecRuleEngine On\nSecRule REQUEST_URI \"@contains /x\" \"id:1,phase:1,deny,status:403\"\n",
        );
        let rulesets = Rulesets::parse(&format!(
            r#"{{"crs": {{"conf": {path:?}, "tenants": ["acme"]}}}}"#
        ))
        .expect("parsed");
        let entry = rulesets.get("crs").expect("entry");
        assert!(entry.allows("acme"));
        assert!(!entry.allows("globex"));
        assert!(rulesets.get("other").is_none());
        assert_eq!(entry.engine().rule_count(), 1);
    }

    #[test]
    fn waf_ruleset_file_refuses_each_wrong_field_naming_it() {
        assert!(reason("[]").contains("invalid type"));
        assert!(reason(r#"{"Bad": {"conf": "/x", "tenants": ["a"]}}"#).contains("name"));
        assert!(reason(r#"{"a": {"conf": "/x"}}"#).contains("tenants"));
        assert!(reason(r#"{"a": {"conf": "/x", "tenants": []}}"#).contains("`tenants`"));
        assert!(reason(r#"{"a": {"conf": "/x", "tenants": [""]}}"#).contains("empty tenant"));
        assert!(reason(r#"{"a": {"conf": "", "tenants": ["a"]}}"#).contains("`conf`"));
        assert!(
            reason(r#"{"a": {"conf": "/x", "tenants": ["a"], "paranoia": 4}}"#)
                .contains("unknown field")
        );
        let missing = reason(r#"{"a": {"conf": "/definitely/not/here.conf", "tenants": ["a"]}}"#);
        assert!(missing.contains("not/here.conf"), "{missing}");
    }

    #[test]
    fn waf_ruleset_file_refuses_a_configuration_that_does_not_parse() {
        let path = conf("SecRule this is not a rule\n");
        let why = reason(&format!(
            r#"{{"a": {{"conf": {path:?}, "tenants": ["a"]}}}}"#
        ));
        assert!(why.contains("rule set \"a\""), "{why}");
    }
}
