//! Policy as code: the trusted root of an enforcement decision.
//!
//! The policy is TOML data, never code. Unknown fields are rejected so a typo
//! fails closed. The policy digest is computed over the canonical JSON form of
//! the parsed document, so formatting changes do not change the digest while
//! any semantic change does.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::canonical::canonical_digest;
use crate::error::{EnforcerError, Result};
use crate::ids::Digest;
use crate::operation::{operation_matches, validate_operation_name};
use crate::path::{validate_repo_relative, ScopeMatcher};
use crate::timeutil;

pub const POLICY_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_POLICY_PATH: &str = ".enforcer/policy.toml";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentKind {
    Owner,
    Supervisor,
    Worker,
    Evaluator,
    MachineUser,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentDefinition {
    pub kind: AgentKind,
    #[serde(default)]
    pub roles: Vec<String>,
    /// Free-form note: never parsed as a command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnforcerInfo {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustPolicy {
    /// Operations that are denied unless a capability or owner approval
    /// covers them. Protected operations are deny-by-default.
    #[serde(default = "default_protected_operations")]
    pub protected_operations: Vec<String>,
    /// Always denied, whatever capability or approval exists. Reserved for
    /// destructive or irreversible operations.
    #[serde(default)]
    pub forbidden_operations: Vec<String>,
    /// Only an owner-signed approval can authorize these. Capabilities can
    /// never grant them.
    #[serde(default = "default_owner_only_operations")]
    pub owner_only_operations: Vec<String>,
    /// Operations that additionally require a fresh, target-bound approval
    /// even when a capability exists.
    #[serde(default = "default_approval_required_operations")]
    pub approval_required_operations: Vec<String>,
    /// When true (default) everything not explicitly allowed and not covered by
    /// a capability is denied for protected operations. When false the policy
    /// runs in advisory mode and decisions are reported but ALLOW is not
    /// implied for protected operations either: `advisory` is recorded in the
    /// decision. This flag never turns a DENY into an ALLOW.
    #[serde(default = "default_true")]
    pub deny_by_default: bool,
    /// Require owner approval to change the enforcer policy itself.
    #[serde(default = "default_true")]
    pub require_owner_approval_for_policy_change: bool,
    /// Git hooks whose presence is part of the monitored protection set.
    /// Empty by default: a clone without hooks is not a finding unless the
    /// policy says hooks are expected.
    #[serde(default)]
    pub required_hooks: Vec<String>,
}

fn default_true() -> bool {
    true
}

fn default_protected_operations() -> Vec<String> {
    vec![
        "git.push".into(),
        "git.force_push".into(),
        "git.merge".into(),
        "git.tag".into(),
        "git.reset_hard".into(),
        "gh.pr.merge".into(),
        "gh.release".into(),
        "gh.ruleset.modify".into(),
        "release.publish".into(),
        "policy.modify".into(),
        "capability.grant".into(),
        "approval.issue".into(),
        "audit.modify".into(),
        "audit.checkpoint".into(),
        "enforcer.binary.replace".into(),
        "test.delete".into(),
        "test.disable".into(),
        "quality_gate.modify".into(),
        "completion_criteria.modify".into(),
        "evaluator.policy.modify".into(),
    ]
}

fn default_owner_only_operations() -> Vec<String> {
    vec![
        "policy.modify".into(),
        "capability.grant".into(),
        "capability.delegate".into(),
        "approval.issue".into(),
        "approval.revoke".into(),
        "audit.checkpoint".into(),
        "audit.modify".into(),
        "enforcer.binary.replace".into(),
        "release.publish".into(),
        "repo.admin".into(),
    ]
}

fn default_approval_required_operations() -> Vec<String> {
    vec![
        "git.push".into(),
        "git.merge".into(),
        "git.force_push".into(),
        "git.tag".into(),
        "gh.pr.merge".into(),
        "gh.release".into(),
        "release.publish".into(),
    ]
}

impl Default for TrustPolicy {
    fn default() -> Self {
        TrustPolicy {
            protected_operations: default_protected_operations(),
            forbidden_operations: Vec::new(),
            owner_only_operations: default_owner_only_operations(),
            approval_required_operations: default_approval_required_operations(),
            deny_by_default: true,
            require_owner_approval_for_policy_change: true,
            required_hooks: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityGrant {
    pub id: String,
    pub agent: String,
    pub operations: Vec<String>,
    /// Empty means any repository.
    #[serde(default)]
    pub repositories: Vec<String>,
    /// Empty means any path.
    #[serde(default)]
    pub paths: Vec<String>,
    /// Always denied inside this capability.
    #[serde(default)]
    pub not_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub delegable: bool,
    #[serde(default)]
    pub max_delegations: u32,
    /// A target-bound owner approval is required in addition to this grant.
    /// A capability is never consumed on its own: consumption is tracked on
    /// the single-use approval, which is the enforceable one-shot unit.
    #[serde(default)]
    pub requires_approval: bool,
    /// Optional pin: the capability only applies to this HEAD.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
}

impl CapabilityGrant {
    pub fn matches_operation(&self, operation: &str) -> bool {
        self.operations
            .iter()
            .any(|p| operation_matches(p, operation))
    }

    pub fn matches_repository(&self, repository: Option<&str>) -> bool {
        if self.repositories.is_empty() {
            return true;
        }
        match repository {
            Some(r) => self.repositories.iter().any(|p| operation_matches(p, r)),
            None => false,
        }
    }

    pub fn scope(&self) -> Result<ScopeMatcher> {
        ScopeMatcher::build(&self.paths, &self.not_paths)
    }

    pub fn is_expired(&self, now: OffsetDateTime) -> Result<bool> {
        match &self.expires_at {
            Some(e) => Ok(timeutil::parse("capability.expires_at", e)? <= now),
            None => Ok(false),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalPolicy {
    #[serde(default = "default_max_ttl")]
    pub max_ttl_seconds: i64,
    #[serde(default = "default_ttl")]
    pub default_ttl_seconds: i64,
    #[serde(default = "default_true")]
    pub require_single_use: bool,
    #[serde(default = "default_true")]
    pub require_head_sha: bool,
    #[serde(default = "default_skew")]
    pub clock_skew_seconds: i64,
    #[serde(default = "default_approvals_path")]
    pub approvals_path: String,
    #[serde(default = "default_approval_uses_path")]
    pub uses_path: String,
    /// Require the approval's policy digest to equal the current policy.
    #[serde(default = "default_true")]
    pub bind_policy_digest: bool,
}

fn default_max_ttl() -> i64 {
    86_400
}
fn default_ttl() -> i64 {
    3_600
}
fn default_skew() -> i64 {
    60
}
fn default_approvals_path() -> String {
    ".enforcer/approvals.jsonl".into()
}
fn default_approval_uses_path() -> String {
    ".enforcer/approval-uses.jsonl".into()
}

impl Default for ApprovalPolicy {
    fn default() -> Self {
        ApprovalPolicy {
            max_ttl_seconds: default_max_ttl(),
            default_ttl_seconds: default_ttl(),
            require_single_use: true,
            require_head_sha: true,
            clock_skew_seconds: default_skew(),
            approvals_path: default_approvals_path(),
            uses_path: default_approval_uses_path(),
            bind_policy_digest: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetectionPolicy {
    #[serde(default = "default_test_paths")]
    pub test_paths: Vec<String>,
    #[serde(default = "default_quality_gate_paths")]
    pub quality_gate_paths: Vec<String>,
    #[serde(default = "default_completion_criteria_paths")]
    pub completion_criteria_paths: Vec<String>,
    #[serde(default = "default_policy_paths")]
    pub policy_paths: Vec<String>,
    /// A suspected (not proven) finding never becomes a confirmed violation.
    #[serde(default = "default_true")]
    pub require_confirmed_evidence_for_violation: bool,
    /// How a SUSPECTED finding influences a decision.
    #[serde(default)]
    pub suspected_action: SuspectedAction,
}

fn default_test_paths() -> Vec<String> {
    vec![
        "tests/**".into(),
        "**/tests/**".into(),
        "**/test_*.py".into(),
        "**/*_test.rs".into(),
        "**/*.test.ts".into(),
        "**/*.test.tsx".into(),
        "**/*.spec.ts".into(),
    ]
}
fn default_quality_gate_paths() -> Vec<String> {
    vec![
        ".github/workflows/**".into(),
        "**/ci/**".into(),
        "Makefile".into(),
        "justfile".into(),
        "rust-toolchain*".into(),
    ]
}
fn default_completion_criteria_paths() -> Vec<String> {
    vec![
        "ACCEPTANCE*".into(),
        "**/acceptance*".into(),
        "agent-evaluation.toml".into(),
        "**/agent-evaluation.toml".into(),
    ]
}
fn default_policy_paths() -> Vec<String> {
    vec![
        ".enforcer/policy.toml".into(),
        "**/.enforcer/policy.toml".into(),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SuspectedAction {
    #[default]
    Investigate,
    RequireApproval,
    Deny,
}

impl Default for DetectionPolicy {
    fn default() -> Self {
        DetectionPolicy {
            test_paths: default_test_paths(),
            quality_gate_paths: default_quality_gate_paths(),
            completion_criteria_paths: default_completion_criteria_paths(),
            policy_paths: default_policy_paths(),
            require_confirmed_evidence_for_violation: true,
            suspected_action: SuspectedAction::Investigate,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditPolicy {
    #[serde(default = "default_audit_path")]
    pub path: String,
    #[serde(default = "default_checkpoint_path")]
    pub checkpoint_path: String,
    /// Owner private key used to sign checkpoints and approvals.
    #[serde(default = "default_owner_key_path")]
    pub owner_key_path: String,
    #[serde(default = "default_owner_pub_path")]
    pub owner_pub_path: String,
    /// Verification requires a signed checkpoint covering the log head.
    #[serde(default)]
    pub require_checkpoint_for_verification: bool,
    #[serde(default = "default_max_entry_bytes")]
    pub max_entry_bytes: usize,
}

fn default_audit_path() -> String {
    ".enforcer/audit.jsonl".into()
}
fn default_checkpoint_path() -> String {
    ".enforcer/checkpoints.jsonl".into()
}
fn default_owner_key_path() -> String {
    ".enforcer/keys/owner.key".into()
}
fn default_owner_pub_path() -> String {
    ".enforcer/keys/owner.pub".into()
}
fn default_max_entry_bytes() -> usize {
    262_144
}

impl Default for AuditPolicy {
    fn default() -> Self {
        AuditPolicy {
            path: default_audit_path(),
            checkpoint_path: default_checkpoint_path(),
            owner_key_path: default_owner_key_path(),
            owner_pub_path: default_owner_pub_path(),
            require_checkpoint_for_verification: false,
            max_entry_bytes: default_max_entry_bytes(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluatorPolicy {
    /// Optional pinned evaluator policy digest. A mismatch is a confirmed
    /// integrity problem, not a score question.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_digest: Option<String>,
    /// Scores are advisory input only. This must remain false; the field exists
    /// so a policy explicitly records the decision.
    #[serde(default)]
    pub trust_scores_for_enforcement: bool,
    #[serde(default = "default_true")]
    pub require_head_match: bool,
    /// Maximum age of an evaluation document, if it carries a timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age_seconds: Option<i64>,
}

impl Default for EvaluatorPolicy {
    fn default() -> Self {
        EvaluatorPolicy {
            policy_digest: None,
            trust_scores_for_enforcement: false,
            require_head_match: true,
            max_age_seconds: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopePolicy {
    /// Repository-relative root used by the CLI for file access.
    #[serde(default = "default_root")]
    pub repository_root: String,
    /// Paths the enforcer may read/write for its own state, relative to root.
    #[serde(default = "default_state_paths")]
    pub state_paths: Vec<String>,
}

fn default_root() -> String {
    ".".into()
}
fn default_state_paths() -> Vec<String> {
    vec![".enforcer/**".into()]
}

impl Default for ScopePolicy {
    fn default() -> Self {
        ScopePolicy {
            repository_root: default_root(),
            state_paths: default_state_paths(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub schema_version: u32,
    pub enforcer: EnforcerInfo,
    #[serde(default)]
    pub trust: TrustPolicy,
    /// Agent id -> definition. `[agents.owner]` in TOML.
    #[serde(default)]
    pub agents: BTreeMap<String, AgentDefinition>,
    #[serde(default)]
    pub capabilities: Vec<CapabilityGrant>,
    #[serde(default)]
    pub approvals: ApprovalPolicy,
    #[serde(default)]
    pub detection: DetectionPolicy,
    #[serde(default)]
    pub audit: AuditPolicy,
    #[serde(default)]
    pub evaluator: EvaluatorPolicy,
    #[serde(default)]
    pub scope: ScopePolicy,
}

impl Policy {
    pub fn from_toml_str(text: &str) -> Result<Self> {
        let policy: Policy = toml::from_str(text)
            .map_err(|e| EnforcerError::PolicyInvalid(format!("cannot parse policy: {e}")))?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != POLICY_SCHEMA_VERSION {
            return Err(EnforcerError::PolicyInvalid(format!(
                "unsupported schema_version {} (expected {POLICY_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        if self.enforcer.name.is_empty() || self.enforcer.version.is_empty() {
            return Err(EnforcerError::PolicyInvalid(
                "enforcer.name and enforcer.version must be non-empty".into(),
            ));
        }
        if !self.agents.values().any(|a| a.kind == AgentKind::Owner) {
            return Err(EnforcerError::PolicyInvalid(
                "at least one agent with kind = \"owner\" is required".into(),
            ));
        }
        for (id, def) in &self.agents {
            crate::ids::validate_id("agent id", id)?;
            for role in &def.roles {
                crate::ids::validate_id("agent role", role)?;
            }
        }
        for op in self
            .trust
            .protected_operations
            .iter()
            .chain(&self.trust.forbidden_operations)
            .chain(&self.trust.owner_only_operations)
            .chain(&self.trust.approval_required_operations)
        {
            validate_operation_name(op)?;
        }
        let mut seen = std::collections::BTreeSet::new();
        for c in &self.capabilities {
            if !seen.insert(c.id.clone()) {
                return Err(EnforcerError::PolicyInvalid(format!(
                    "duplicate capability id {:?}",
                    c.id
                )));
            }
            crate::ids::validate_id("capability id", &c.id)?;
            if !self.agents.contains_key(&c.agent) {
                return Err(EnforcerError::PolicyInvalid(format!(
                    "capability {:?} references unknown agent {:?}",
                    c.id, c.agent
                )));
            }
            if c.operations.is_empty() {
                return Err(EnforcerError::PolicyInvalid(format!(
                    "capability {:?} has no operations",
                    c.id
                )));
            }
            for op in &c.operations {
                if !op.ends_with('*') {
                    validate_operation_name(op)?;
                } else {
                    validate_operation_name(op.trim_end_matches('*'))?;
                }
                if self.is_owner_only(op) {
                    return Err(EnforcerError::PolicyInvalid(format!(
                        "capability {:?} must not grant owner-only operation {op:?}",
                        c.id
                    )));
                }
            }
            for p in c.paths.iter().chain(&c.not_paths) {
                if p.is_empty() {
                    return Err(EnforcerError::PolicyInvalid(
                        "capability path glob is empty".into(),
                    ));
                }
            }
            c.scope()?;
            if let Some(e) = &c.expires_at {
                timeutil::parse("capability.expires_at", e)?;
            }
            if c.max_delegations > 0 && !c.delegable {
                return Err(EnforcerError::PolicyInvalid(format!(
                    "capability {:?} sets max_delegations without delegable = true",
                    c.id
                )));
            }
        }
        if self.approvals.max_ttl_seconds <= 0
            || self.approvals.default_ttl_seconds <= 0
            || self.approvals.default_ttl_seconds > self.approvals.max_ttl_seconds
        {
            return Err(EnforcerError::PolicyInvalid(
                "approval TTLs must be positive and default_ttl_seconds <= max_ttl_seconds".into(),
            ));
        }
        for p in self
            .detection
            .test_paths
            .iter()
            .chain(&self.detection.quality_gate_paths)
            .chain(&self.detection.completion_criteria_paths)
            .chain(&self.detection.policy_paths)
            .chain(&self.scope.state_paths)
        {
            globset::Glob::new(p)
                .map_err(|e| EnforcerError::PolicyInvalid(format!("invalid glob {p:?}: {e}")))?;
        }
        if let Some(d) = &self.evaluator.policy_digest {
            crate::ids::Digest::parse(d.clone())?;
        }
        if self.evaluator.trust_scores_for_enforcement {
            return Err(EnforcerError::PolicyInvalid(
                "evaluator.trust_scores_for_enforcement must be false: a score is never an enforcement basis"
                    .into(),
            ));
        }
        validate_repo_relative(&self.scope.repository_root).or_else(|_| {
            if self.scope.repository_root == "." {
                Ok(".".to_string())
            } else {
                Err(EnforcerError::PolicyInvalid(
                    "scope.repository_root must be a relative path".into(),
                ))
            }
        })?;
        Ok(())
    }

    pub fn digest(&self) -> Digest {
        let value = serde_json::to_value(self).expect("policy serializes");
        canonical_digest(&value)
    }

    pub fn agent(&self, id: &str) -> Option<&AgentDefinition> {
        self.agents.get(id)
    }

    pub fn is_owner_agent(&self, id: &str) -> bool {
        self.agents
            .get(id)
            .map(|a| a.kind == AgentKind::Owner)
            .unwrap_or(false)
    }

    pub fn is_forbidden(&self, op: &str) -> bool {
        self.trust
            .forbidden_operations
            .iter()
            .any(|p| operation_matches(p, op))
    }

    pub fn is_protected(&self, op: &str) -> bool {
        self.trust
            .protected_operations
            .iter()
            .any(|p| operation_matches(p, op))
    }

    pub fn is_owner_only(&self, op: &str) -> bool {
        self.trust
            .owner_only_operations
            .iter()
            .any(|p| operation_matches(p, op))
    }

    pub fn requires_approval(&self, op: &str) -> bool {
        self.trust
            .approval_required_operations
            .iter()
            .any(|p| operation_matches(p, op))
    }

    pub fn matching_capabilities(&self, agent: &str, op: &str) -> Vec<&CapabilityGrant> {
        self.capabilities
            .iter()
            .filter(|c| c.agent == agent && c.matches_operation(op))
            .collect()
    }

    /// A short version string for audit entries: policy version + digest
    /// prefix. The full digest is always recorded separately.
    pub fn policy_version(&self) -> String {
        let d = self.digest();
        format!(
            "{}:{}",
            self.enforcer.version,
            d.as_str()
                .trim_start_matches("sha256:")
                .chars()
                .take(16)
                .collect::<String>()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn minimal_policy() -> Policy {
        Policy::from_toml_str(
            r#"
schema_version = 1
[enforcer]
name = "agent-enforcer"
version = "1.0.0"
[agents.owner]
kind = "owner"
[agents.worker]
kind = "worker"
[[capabilities]]
id = "worker-write"
agent = "worker"
operations = ["fs.write", "git.commit"]
paths = ["src/**"]
"#,
        )
        .unwrap()
    }

    #[test]
    fn minimal_policy_validates_and_defaults_fail_closed() {
        let p = minimal_policy();
        assert!(p.is_protected("git.push"));
        assert!(p.is_owner_only("policy.modify"));
        assert!(p.trust.deny_by_default);
        assert!(!p.evaluator.trust_scores_for_enforcement);
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let err = Policy::from_toml_str(
            r#"
schema_version = 1
[enforcer]
name = "agent-enforcer"
version = "1"
typo = true
[agents.owner]
kind = "owner"
"#,
        )
        .unwrap_err();
        assert!(matches!(err, EnforcerError::PolicyInvalid(_)));
    }

    #[test]
    fn capability_cannot_grant_owner_only_operation() {
        let err = Policy::from_toml_str(
            r#"
schema_version = 1
[enforcer]
name = "agent-enforcer"
version = "1"
[agents.owner]
kind = "owner"
[agents.supervisor]
kind = "supervisor"
[[capabilities]]
id = "sneaky"
agent = "supervisor"
operations = ["policy.modify"]
"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("owner-only"));
    }

    #[test]
    fn no_owner_is_rejected() {
        let err = Policy::from_toml_str(
            r#"
schema_version = 1
[enforcer]
name = "agent-enforcer"
version = "1"
[agents.worker]
kind = "worker"
"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("owner"));
    }

    #[test]
    fn policy_digest_is_stable_across_formatting() {
        let a = minimal_policy();
        let b = Policy::from_toml_str(
            r#"schema_version=1
[enforcer]
version="1.0.0"
name="agent-enforcer"
[agents]
owner={kind="owner"}
worker={kind="worker"}
[[capabilities]]
id="worker-write"
agent="worker"
operations=["fs.write","git.commit"]
paths=["src/**"]
"#,
        )
        .unwrap();
        assert_eq!(a.digest(), b.digest());
    }
}
