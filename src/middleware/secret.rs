//! A secret in a middleware's configuration: `Debug` shows nothing of it and there is no
//! `Serialize`, so neither a log line nor an explain document can carry it. Read it only where it
//! is used, with [`Secret::expose`].

use std::fmt;

use serde::Deserialize;

/// A secret string from a snapshot.
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(transparent)]
pub(crate) struct Secret(String);

impl Secret {
    /// A secret from text the operator supplied.
    pub(crate) fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    /// The secret itself: the one call that can leak it.
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn a_secret_prints_as_redacted() {
        let secret: Secret = serde_json::from_str("\"hunter2\"").expect("a string");
        assert_eq!(format!("{secret:?}"), "[redacted]");
        assert_eq!(secret.expose(), "hunter2");
    }
}
