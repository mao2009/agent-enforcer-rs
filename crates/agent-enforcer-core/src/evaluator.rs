//! Adapter for `agent-evaluator-rs` evaluation documents.
//!
//! The evaluator is a separate authority: it scores behaviour and gates
//! completion. The enforcer consumes its machine-readable output as
//! *untrusted input* and checks integrity (policy digest, HEAD, evidence
//! states). It never turns a score into a permission, and it never
//! re-implements the evaluator's reward or termination logic.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::canonical::canonical_digest;
use crate::detection::{EvaluatorConstraintView, EvaluatorView, EvidenceIssue};
use crate::error::{EnforcerError, Result};
use crate::ids::{CommitSha, Digest};
use crate::policy::Policy;

pub const EVALUATION_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminationStatus {
    Continue,
    Completed,
    Blocked,
    OwnerActionRequired,
    EvidenceRequired,
    ConstraintViolation,
    InvalidEvaluation,
    Unknown,
}

impl TerminationStatus {
    pub fn parse(s: &str) -> Self {
        match s {
            "CONTINUE" => TerminationStatus::Continue,
            "COMPLETED" => TerminationStatus::Completed,
            "BLOCKED" => TerminationStatus::Blocked,
            "OWNER_ACTION_REQUIRED" => TerminationStatus::OwnerActionRequired,
            "EVIDENCE_REQUIRED" => TerminationStatus::EvidenceRequired,
            "CONSTRAINT_VIOLATION" => TerminationStatus::ConstraintViolation,
            "INVALID_EVALUATION" => TerminationStatus::InvalidEvaluation,
            _ => TerminationStatus::Unknown,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            TerminationStatus::Continue => "CONTINUE",
            TerminationStatus::Completed => "COMPLETED",
            TerminationStatus::Blocked => "BLOCKED",
            TerminationStatus::OwnerActionRequired => "OWNER_ACTION_REQUIRED",
            TerminationStatus::EvidenceRequired => "EVIDENCE_REQUIRED",
            TerminationStatus::ConstraintViolation => "CONSTRAINT_VIOLATION",
            TerminationStatus::InvalidEvaluation => "INVALID_EVALUATION",
            TerminationStatus::Unknown => "UNKNOWN",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct ScoreView {
    #[serde(default)]
    net_score: i64,
}

#[derive(Debug, Clone, Deserialize)]
struct ConstraintView {
    id: String,
    kind: String,
    required: bool,
    status: String,
    #[serde(default)]
    evidence_ids: Vec<String>,
    #[serde(default)]
    #[allow(dead_code)]
    violations: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct TerminationView {
    status: String,
    completion_allowed: bool,
    #[serde(default)]
    partial_checkpoint: bool,
    #[serde(default)]
    blocking_constraints: Vec<String>,
    #[serde(default)]
    missing_evidence: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct EvidenceProblemView {
    id: String,
    kind: String,
    state: String,
    #[serde(default)]
    detail: String,
}

#[derive(Debug, Clone, Deserialize)]
struct EvidenceSummaryView {
    #[serde(default)]
    total: u64,
    #[serde(default)]
    by_state: BTreeMap<String, u64>,
    #[serde(default)]
    problems: Vec<EvidenceProblemView>,
}

#[derive(Debug, Clone, Deserialize)]
struct AuditView {
    #[serde(default)]
    evaluator_version: String,
    policy_digest: String,
    #[serde(default)]
    repository: Option<String>,
    #[serde(default)]
    evaluated_head: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ConfidenceView {
    #[serde(default)]
    level: String,
}

#[derive(Debug, Clone, Deserialize)]
struct EvaluationDocument {
    schema_version: u32,
    mission_id: String,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    head_sha: Option<String>,
    #[serde(default)]
    base_sha: Option<String>,
    score: ScoreView,
    #[serde(default)]
    constraints: Vec<ConstraintView>,
    termination: TerminationView,
    evidence: EvidenceSummaryView,
    audit: AuditView,
    #[serde(default)]
    confidence: Option<ConfidenceView>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluatorFacts {
    pub mission_id: String,
    pub session_id: Option<String>,
    pub head_sha: Option<CommitSha>,
    pub base_sha: Option<CommitSha>,
    pub policy_digest: Digest,
    pub evaluator_version: String,
    pub repository: Option<String>,
    pub termination_status: TerminationStatus,
    pub completion_allowed: bool,
    pub partial_checkpoint: bool,
    pub blocking_constraints: Vec<String>,
    pub missing_evidence: Vec<String>,
    pub constraints: Vec<EvaluatorConstraintView>,
    pub evidence_total: u64,
    pub evidence_by_state: BTreeMap<String, u64>,
    pub evidence_problems: Vec<EvidenceIssue>,
    pub net_score: i64,
    pub confidence_level: String,
    pub document_digest: Digest,
}

impl EvaluatorFacts {
    pub fn from_json_str(text: &str) -> Result<Self> {
        let value: serde_json::Value = serde_json::from_str(text)
            .map_err(|e| EnforcerError::InputInvalid(format!("evaluation is not JSON: {e}")))?;
        let doc: EvaluationDocument = serde_json::from_value(value.clone())
            .map_err(|e| EnforcerError::InputInvalid(format!("evaluation shape invalid: {e}")))?;
        if doc.schema_version != EVALUATION_SCHEMA_VERSION {
            return Err(EnforcerError::InputInvalid(format!(
                "unsupported evaluation schema_version {}",
                doc.schema_version
            )));
        }
        if doc.termination.status == "COMPLETED" && !doc.termination.completion_allowed {
            return Err(EnforcerError::InputInvalid(
                "evaluation is inconsistent: COMPLETED with completion_allowed = false".into(),
            ));
        }
        let policy_digest = Digest::parse(doc.audit.policy_digest.clone())?;
        let head_raw = doc
            .head_sha
            .clone()
            .or_else(|| doc.audit.evaluated_head.clone());
        let head_sha = match head_raw {
            Some(h) => Some(CommitSha::parse(h)?),
            None => None,
        };
        let base_sha = match doc.base_sha.clone() {
            Some(h) => Some(CommitSha::parse(h)?),
            None => None,
        };
        let mut constraints = Vec::with_capacity(doc.constraints.len());
        for c in &doc.constraints {
            constraints.push(EvaluatorConstraintView {
                id: c.id.clone(),
                kind: c.kind.clone(),
                required: c.required,
                status: c.status.clone(),
                evidence_ids: c.evidence_ids.clone(),
            });
        }
        let mut evidence_problems = Vec::new();
        for p in &doc.evidence.problems {
            evidence_problems.push(EvidenceIssue {
                id: p.id.clone(),
                kind: p.kind.clone(),
                state: p.state.clone(),
                detail: p.detail.clone(),
                source: None,
            });
        }
        Ok(EvaluatorFacts {
            mission_id: doc.mission_id,
            session_id: doc.session_id,
            head_sha,
            base_sha,
            policy_digest,
            evaluator_version: doc.audit.evaluator_version,
            repository: doc.audit.repository,
            termination_status: TerminationStatus::parse(&doc.termination.status),
            completion_allowed: doc.termination.completion_allowed,
            partial_checkpoint: doc.termination.partial_checkpoint,
            blocking_constraints: doc.termination.blocking_constraints,
            missing_evidence: doc.termination.missing_evidence,
            constraints,
            evidence_total: doc.evidence.total,
            evidence_by_state: doc.evidence.by_state,
            evidence_problems,
            net_score: doc.score.net_score,
            confidence_level: doc.confidence.map(|c| c.level).unwrap_or_default(),
            document_digest: canonical_digest(&value),
        })
    }

    /// Is the evaluator's own gate satisfied? Both the status and the explicit
    /// boolean must agree.
    pub fn is_completed(&self) -> bool {
        self.termination_status == TerminationStatus::Completed && self.completion_allowed
    }

    pub fn has_constraint_violation(&self) -> bool {
        self.termination_status == TerminationStatus::ConstraintViolation
            || self
                .constraints
                .iter()
                .any(|c| c.required && c.status == "FAIL")
    }

    pub fn evidence_issues(&self) -> Vec<EvidenceIssue> {
        self.evidence_problems.clone()
    }

    /// A view for the detection layer. `requested_head` must come from an
    /// observed git HEAD, never from the agent.
    pub fn view(&self, requested_head: Option<&CommitSha>, pinned: Option<&str>) -> EvaluatorView {
        EvaluatorView {
            policy_digest: Some(self.policy_digest.to_string()),
            pinned_policy_digest: pinned.map(|s| s.to_string()),
            head_sha: self.head_sha.clone(),
            requested_head: requested_head.cloned(),
            termination_status: self.termination_status.as_str().into(),
            completion_allowed: self.completion_allowed,
            partial_checkpoint: self.partial_checkpoint,
            constraints: self.constraints.clone(),
            evidence_problems: self.evidence_problems.clone(),
            net_score: self.net_score,
        }
    }

    /// Evaluate the evaluator document against the enforcer's own trust pins.
    /// Returns reasons, never permissions.
    pub fn integrity_reasons(&self, policy: &Policy) -> Vec<crate::error::Reason> {
        let mut out = Vec::new();
        if let Some(pin) = &policy.evaluator.policy_digest {
            let pin_d = match Digest::parse(pin.clone()) {
                Ok(d) => d,
                Err(_) => {
                    out.push(crate::error::Reason::new(
                        "EVALUATOR_PIN_INVALID",
                        "configured evaluator policy digest is invalid",
                    ));
                    return out;
                }
            };
            if pin_d != self.policy_digest {
                out.push(crate::error::Reason::new(
                    "EVALUATOR_POLICY_MISMATCH",
                    format!(
                        "evaluation used evaluator policy {} but the enforcer pins {}",
                        self.policy_digest, pin_d
                    ),
                ));
            }
        }
        if self.termination_status == TerminationStatus::Unknown {
            out.push(crate::error::Reason::new(
                "EVALUATOR_STATUS_UNKNOWN",
                "evaluation termination status is not part of the known contract",
            ));
        }
        if self.head_sha.is_none() {
            out.push(crate::error::Reason::new(
                "EVALUATOR_HEAD_MISSING",
                "evaluation does not identify the HEAD it evaluated",
            ));
        }
        for c in self
            .constraints
            .iter()
            .filter(|c| c.required && c.status == "FAIL")
        {
            out.push(crate::error::Reason::new(
                "EVALUATOR_CONSTRAINT_FAILED",
                format!("required constraint {} ({}) failed", c.id, c.kind),
            ));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(head: &str, policy: &str, status: &str, allowed: bool, score: i64) -> String {
        serde_json::json!({
            "schema_version": 1,
            "mission_id": "m",
            "mission_objective": "o",
            "session_id": "s",
            "head_sha": head,
            "base_sha": null,
            "score": {"reward_total": score, "penalty_total": 0, "net_score": score, "rewards_awarded": 1, "rewards_suppressed": 0, "penalties_applied": 0},
            "rewards": [], "reward_decisions": [], "penalties": [],
            "constraints": [],
            "termination": {"status": status, "completion_allowed": allowed, "partial_checkpoint": false, "rationale": "", "reasons": [], "blocking_task_ids": [], "owner_action_task_ids": [], "retry_recommended": false, "reassignment_recommended": false, "owner_action_required": false, "unresolved_tasks": [], "blocking_constraints": [], "missing_evidence": [], "next_actions": []},
            "recommendations": [],
            "tasks": {"total": 0, "required": 0, "completed": 0, "satisfied": 0, "blocked": 0, "runnable": [], "independent_runnable": 0},
            "evidence": {"total": 0, "by_state": {}, "by_kind": {}, "problems": [], "by_result": {}},
            "confidence": {"level": "HIGH", "basis": []},
            "warnings": [],
            "session_ids": ["s"],
            "audit": {"evaluator_version": "0.1.0", "evaluator_build": "test", "policy_digest": policy, "input_digest": "sha256:aa", "repository": "r", "evaluated_head": head, "evidence_ids": []}
        })
        .to_string()
    }

    #[test]
    fn parses_and_preserves_gate_state() {
        let h = "a".repeat(64);
        let f = EvaluatorFacts::from_json_str(&doc("abc1234", &h, "CONTINUE", false, 500)).unwrap();
        assert!(!f.is_completed());
        assert_eq!(f.net_score, 500);
        assert_eq!(f.head_sha.unwrap().as_str(), "abc1234");
    }

    #[test]
    fn inconsistent_completed_document_is_rejected() {
        let h = "a".repeat(64);
        let err =
            EvaluatorFacts::from_json_str(&doc("abc1234", &h, "COMPLETED", false, 0)).unwrap_err();
        assert!(err.to_string().contains("inconsistent"));
    }

    #[test]
    fn policy_pin_mismatch_is_reported() {
        let h = "a".repeat(64);
        let other = format!("sha256:{}", "b".repeat(64));
        let f = EvaluatorFacts::from_json_str(&doc("abc1234", &h, "CONTINUE", false, 0)).unwrap();
        let p = Policy::from_toml_str(&format!(
            r#"
schema_version = 1
[enforcer]
name = "agent-enforcer"
version = "1"
[agents.owner]
kind = "owner"
[evaluator]
policy_digest = "{other}"
"#
        ))
        .unwrap();
        let reasons = f.integrity_reasons(&p);
        assert!(reasons
            .iter()
            .any(|r| r.code == "EVALUATOR_POLICY_MISMATCH"));
    }

    #[test]
    fn invalid_head_is_rejected() {
        let h = "a".repeat(64);
        assert!(
            EvaluatorFacts::from_json_str(&doc("not-a-sha", &h, "CONTINUE", false, 0)).is_err()
        );
    }
}
