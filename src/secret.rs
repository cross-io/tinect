//! Text whose value must never reach logs, panics or `{:?}` output.

use serde::Deserialize;
use std::fmt;

/// Secret text, such as an encoded private key or a shared authenticator.
/// `Debug` prints a placeholder; [`Secret::expose`] is the only way to read
/// the value.
#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl From<String> for Secret {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for Secret {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}
