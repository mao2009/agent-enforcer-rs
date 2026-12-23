//! Operation requests: what an actor asks to do, against what target, with
//! which claimed approval. Requests are untrusted input.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::canonical::canonical_digest;
use crate::error::{EnforcerError, Result};
use crate::ids::{validate_id, CommitSha, Digest};
use crate::path::validate_repo_relative;

pub const OPERATION_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Actor {
    pub agent_id: String,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
}

impl Actor {
    pub fn validate(&self) -> Result<()> {
        validate_id("agent_id", &self.agent_id)?;
        validate_id("session_id", &self.session_id)?;
        if let Some(t) = &self.task_id {
            validate_id("task_id", t)?;
        }
        Ok(())
    }
}

/// Everything an operation touches. Only fields relevant to the operation are
/// set; validation rejects unknown fields but permits empty targets for
/// global operations (for example `release.publish` with a repository only).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationTarget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<CommitSha>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_sha: Option<CommitSha>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// argv only. Never a shell string.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

impl OperationTarget {
    pub fn validate(&self) -> Result<()> {
        if let Some(r) = &self.repository {
            validate_id("target.repository", r)?;
        }
        if let Some(b) = &self.branch {
            validate_id("target.branch", b)?;
        }
        if let Some(u) = &self.url {
            if u.len() > 4096 || u.chars().any(|c| c.is_control()) {
                return Err(EnforcerError::InputInvalid("invalid target.url".into()));
            }
        }
        for p in &self.paths {
            validate_repo_relative(p)?;
        }
        for arg in &self.command {
            if arg.len() > 8192 || arg.contains('\0') {
                return Err(EnforcerError::InputInvalid(
                    "invalid command argument".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn digest(&self) -> Result<Digest> {
        let v = serde_json::to_value(self)?;
        Ok(canonical_digest(&v))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationRequest {
    pub schema_version: u32,
    pub operation: String,
    pub actor: Actor,
    #[serde(default)]
    pub target: OperationTarget,
    pub requested_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub justification: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

impl OperationRequest {
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != OPERATION_SCHEMA_VERSION {
            return Err(EnforcerError::InputInvalid(format!(
                "unsupported operation schema_version {}",
                self.schema_version
            )));
        }
        validate_operation_name(&self.operation)?;
        self.actor.validate()?;
        self.target.validate()?;
        crate::timeutil::parse("requested_at", &self.requested_at)?;
        if let Some(j) = &self.justification {
            if j.len() > 8192 || j.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
                return Err(EnforcerError::InputInvalid("invalid justification".into()));
            }
        }
        if let Some(a) = &self.approval_id {
            validate_id("approval_id", a)?;
        }
        if let Some(n) = &self.nonce {
            validate_id("nonce", n)?;
        }
        for (k, v) in &self.metadata {
            validate_id("metadata key", k)?;
            if v.len() > 4096 {
                return Err(EnforcerError::InputInvalid(
                    "metadata value too long".into(),
                ));
            }
        }
        Ok(())
    }

    /// Digest of the request without the claimed approval id or the request
    /// timestamp: an approval is bound to what is requested (actor, operation,
    /// target, justification, nonce, metadata), not to when it was typed or to
    /// the proof that accompanies it.
    pub fn request_digest(&self) -> Result<Digest> {
        let mut v = serde_json::to_value(self)?;
        if let Some(obj) = v.as_object_mut() {
            obj.remove("approval_id");
            obj.remove("requested_at");
        }
        Ok(canonical_digest(&v))
    }
}

/// Operation names are lowercase identifiers with `.`, `_` or `-` separators:
/// `git.push`, `fs.write`, `gh.pr.merge`, `release.publish`.
pub fn validate_operation_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 128 {
        return Err(EnforcerError::InputInvalid(
            "operation name must be 1-128 bytes".into(),
        ));
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap();
    if !first.is_ascii_lowercase() {
        return Err(EnforcerError::InputInvalid(format!(
            "operation name {name:?} must start with a lowercase letter"
        )));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
    {
        return Err(EnforcerError::InputInvalid(format!(
            "operation name {name:?} contains invalid characters"
        )));
    }
    Ok(())
}

/// Prefix matching used by policy entries: an entry ending in `*` matches any
/// operation with that prefix; otherwise the match is exact.
pub fn operation_matches(pattern: &str, operation: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => operation.starts_with(prefix),
        None => pattern == operation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operation_names() {
        for ok in [
            "git.push",
            "fs.write",
            "gh.pr.merge",
            "a",
            "release.publish",
        ] {
            validate_operation_name(ok).unwrap();
        }
        for bad in ["", "Git.push", "git push", "../x", "a/b", "1abc"] {
            assert!(validate_operation_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn prefix_matching() {
        assert!(operation_matches("git.*", "git.push"));
        assert!(!operation_matches("git.*", "gh.pr.merge"));
        assert!(operation_matches("git.push", "git.push"));
        assert!(!operation_matches("git.push", "git.push.force"));
    }
}
