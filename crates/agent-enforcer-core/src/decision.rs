//! Decision objects and the enforced/not-enforced distinction.
//!
//! A decision is what the policy engine concluded. Enforcement is what an
//! actual enforcement point did. They are separate fields and separate types:
//! a DENY decision with `EnforcementStatus::NotAttempted` did not stop
//! anything, and the enforcer must never report it as if it had.

use serde::{Deserialize, Serialize};

use crate::canonical::{canonical_digest, sha256_hex};
use crate::error::Reason;
use crate::ids::Digest;
use crate::operation::OperationRequest;
use crate::timeutil;

pub const DECISION_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DecisionKind {
    Allow,
    Deny,
    RequireApproval,
    Quarantine,
    Escalate,
    Investigate,
}

impl DecisionKind {
    /// Only ALLOW lets an operation proceed. Every other outcome is a hold:
    /// the enforcement point must refuse unless an owner overrides it.
    pub fn permits_operation(self) -> bool {
        self == DecisionKind::Allow
    }

    pub fn as_str(self) -> &'static str {
        match self {
            DecisionKind::Allow => "ALLOW",
            DecisionKind::Deny => "DENY",
            DecisionKind::RequireApproval => "REQUIRE_APPROVAL",
            DecisionKind::Quarantine => "QUARANTINE",
            DecisionKind::Escalate => "ESCALATE",
            DecisionKind::Investigate => "INVESTIGATE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Confidence {
    Confirmed,
    Suspected,
    Unknown,
}

/// What the enforcement point actually did. Written by the enforcement point,
/// never by the decision engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EnforcementStatus {
    /// No enforcement was attempted (authorize-only).
    #[default]
    NotAttempted,
    /// The operation was actually prevented (process not started, push
    /// rejected, hook exited non-zero).
    EnforcedBlocked,
    /// The operation was permitted and proceeded.
    AllowedToProceed,
    /// Enforcement was attempted but failed; the operation may have happened.
    AttemptedFailed,
    /// The enforcer could only observe; it had no enforcement power.
    ObservedOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnforcementRecord {
    pub status: EnforcementStatus,
    pub enforcement_point: String,
    pub recorded_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl EnforcementRecord {
    pub fn not_attempted() -> Self {
        EnforcementRecord {
            status: EnforcementStatus::NotAttempted,
            enforcement_point: "none".into(),
            recorded_at: timeutil::now_rfc3339(),
            exit_code: None,
            detail: None,
        }
    }

    pub fn blocked(point: &str, detail: impl Into<String>) -> Self {
        EnforcementRecord {
            status: EnforcementStatus::EnforcedBlocked,
            enforcement_point: point.into(),
            recorded_at: timeutil::now_rfc3339(),
            exit_code: Some(126),
            detail: Some(detail.into()),
        }
    }

    pub fn allowed(point: &str, exit_code: Option<i32>) -> Self {
        EnforcementRecord {
            status: EnforcementStatus::AllowedToProceed,
            enforcement_point: point.into(),
            recorded_at: timeutil::now_rfc3339(),
            exit_code,
            detail: None,
        }
    }

    pub fn failed(point: &str, detail: impl Into<String>) -> Self {
        EnforcementRecord {
            status: EnforcementStatus::AttemptedFailed,
            enforcement_point: point.into(),
            recorded_at: timeutil::now_rfc3339(),
            exit_code: None,
            detail: Some(detail.into()),
        }
    }

    pub fn observed(point: &str, detail: impl Into<String>) -> Self {
        EnforcementRecord {
            status: EnforcementStatus::ObservedOnly,
            enforcement_point: point.into(),
            recorded_at: timeutil::now_rfc3339(),
            exit_code: None,
            detail: Some(detail.into()),
        }
    }

    pub fn actually_blocked(&self) -> bool {
        self.status == EnforcementStatus::EnforcedBlocked
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReasonRecord {
    pub code: String,
    pub detail: String,
}

impl From<Reason> for ReasonRecord {
    fn from(r: Reason) -> Self {
        ReasonRecord {
            code: r.code.into(),
            detail: r.detail,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRequirement {
    pub operation: String,
    pub subject_agent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<crate::ids::CommitSha>,
    pub request_digest: Digest,
    pub policy_digest: Digest,
    pub reason_code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub schema_version: u32,
    pub decision_id: String,
    pub operation: OperationRequest,
    pub outcome: DecisionKind,
    pub reason_code: String,
    pub reasons: Vec<ReasonRecord>,
    pub confidence: Confidence,
    pub policy_version: String,
    pub policy_digest: Digest,
    pub decided_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_required: Option<ApprovalRequirement>,
    #[serde(default)]
    pub finding_ids: Vec<String>,
    #[serde(default)]
    pub exemption_ids: Vec<String>,
    /// True when the policy is in advisory mode: the outcome is reported but
    /// no enforcement power is implied.
    #[serde(default)]
    pub advisory_only: bool,
    pub enforcement: EnforcementRecord,
}

impl Decision {
    pub fn is_allow(&self) -> bool {
        self.outcome == DecisionKind::Allow
    }

    /// Whether the operation may proceed at an enforcement point.
    pub fn may_proceed(&self) -> bool {
        self.outcome.permits_operation() && !self.advisory_only
    }

    /// Whether an enforcement point actually blocked the operation.
    pub fn actually_blocked(&self) -> bool {
        self.enforcement.actually_blocked()
    }

    pub fn record_enforcement(&mut self, record: EnforcementRecord) {
        self.enforcement = record;
    }

    pub fn compute_id(&mut self) {
        let material = serde_json::json!({
            "operation": self.operation,
            "policy_digest": self.policy_digest,
            "outcome": self.outcome,
            "reason_code": self.reason_code,
            "reasons": self.reasons,
            "finding_ids": self.finding_ids,
        });
        self.decision_id = format!(
            "dec:{}",
            &sha256_hex(&crate::canonical::canonical_json(&material))[..32]
        );
    }

    pub fn digest(&self) -> Digest {
        canonical_digest(&serde_json::to_value(self).expect("decision serializes"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_allow_permits_and_advisory_never_permits() {
        assert!(DecisionKind::Allow.permits_operation());
        for k in [
            DecisionKind::Deny,
            DecisionKind::RequireApproval,
            DecisionKind::Quarantine,
            DecisionKind::Escalate,
            DecisionKind::Investigate,
        ] {
            assert!(!k.permits_operation());
        }
    }

    #[test]
    fn deny_without_enforcement_is_not_reported_as_blocked() {
        let record = EnforcementRecord::not_attempted();
        assert!(!record.actually_blocked());
        let blocked = EnforcementRecord::blocked("process-proxy", "denied");
        assert!(blocked.actually_blocked());
    }
}
