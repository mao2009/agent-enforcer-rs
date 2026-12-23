use serde::{Deserialize, Serialize};

use crate::error::{EnforcerError, Result};

pub const MAX_ID_LEN: usize = 256;

/// Validate an identifier used in events, approvals and audit entries.
///
/// Identifiers are bounded, non-empty and free of control characters. They are
/// never interpreted as paths or commands.
pub fn validate_id(field: &str, value: &str) -> Result<()> {
    if value.is_empty() {
        return Err(EnforcerError::InputInvalid(format!("{field} is empty")));
    }
    if value.len() > MAX_ID_LEN {
        return Err(EnforcerError::InputInvalid(format!(
            "{field} exceeds {MAX_ID_LEN} bytes"
        )));
    }
    if value.chars().any(|c| c.is_control()) {
        return Err(EnforcerError::InputInvalid(format!(
            "{field} contains control characters"
        )));
    }
    Ok(())
}

/// A hex SHA-1/SHA-256 style git object name (7-64 hex chars).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CommitSha(pub String);

impl CommitSha {
    pub fn parse(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        let ok = (7..=64).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_hexdigit());
        if !ok {
            return Err(EnforcerError::InputInvalid(format!(
                "invalid commit sha: {value:?}"
            )));
        }
        Ok(CommitSha(value.to_ascii_lowercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A `sha256:<64 hex>` digest. Hex alone is accepted on input for
/// compatibility with tools that omit the prefix.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Digest(pub String);

impl Digest {
    pub fn parse(value: impl Into<String>) -> Result<Self> {
        let raw = value.into();
        let hex = raw.strip_prefix("sha256:").unwrap_or(&raw);
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(EnforcerError::InputInvalid(format!(
                "invalid sha256 digest: {raw:?}"
            )));
        }
        Ok(Digest(format!("sha256:{}", hex.to_ascii_lowercase())))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commit_sha_validation() {
        assert!(CommitSha::parse("abc1234").is_ok());
        assert!(CommitSha::parse("ABC1234").is_ok());
        assert!(CommitSha::parse("abc").is_err());
        assert!(CommitSha::parse("xyz1234").is_err());
        assert!(CommitSha::parse("abc1234 ").is_err());
    }

    #[test]
    fn digest_validation() {
        let h = "a".repeat(64);
        assert_eq!(Digest::parse(&h).unwrap().as_str(), format!("sha256:{h}"));
        assert!(Digest::parse("sha256:abc").is_err());
        assert!(Digest::parse(format!("sha256:{}", "z".repeat(64))).is_err());
    }
}
