//! The decision engine. Pure: it reads policy, approvals, findings and
//! evaluator facts and returns a decision. It performs no I/O and records no
//! enforcement.

use time::OffsetDateTime;

use crate::approval::{
    ApprovalCheck, ApprovalLedger, Confidence as ApprovalConfidence, DelegatedCapability,
    OwnerPublicKey,
};
use crate::capability::{self, CapabilityCheck};
use crate::decision::{
    ApprovalRequirement, Confidence, Decision, DecisionKind, EnforcementRecord, ReasonRecord,
    DECISION_SCHEMA_VERSION,
};
use crate::detection::{Disposition, Finding, FindingClass, Severity};
use crate::error::Result;
use crate::evaluator::EvaluatorFacts;
use crate::operation::OperationRequest;
use crate::policy::{Policy, SuspectedAction};
use crate::timeutil;

pub struct EngineContext<'a> {
    pub policy: &'a Policy,
    pub approvals: &'a ApprovalLedger,
    pub owner: Option<&'a OwnerPublicKey>,
    pub delegations: &'a [DelegatedCapability],
    pub findings: &'a [Finding],
    pub evaluator: Option<&'a EvaluatorFacts>,
    pub now: OffsetDateTime,
}

/// Whether an operation name is recognized by this policy or the built-in
/// engine lists. Recognition means: it appears in a trust list, it matches
/// some capability grant (for any agent), or it is a completion operation.
/// Unrecognized names (including aliases such as `merge` or `push_main`
/// that evade the protected list) are treated as unknown operations.
fn operation_recognized(policy: &Policy, op: &str) -> bool {
    policy.is_protected(op)
        || policy.is_owner_only(op)
        || policy.requires_approval(op)
        || policy.is_forbidden(op)
        || COMPLETION_OPERATIONS.contains(&op)
        || policy
            .capabilities
            .iter()
            .any(|c| c.matches_operation(op))
}

/// Operations whose authorization must consider the evaluator gate.
pub const COMPLETION_OPERATIONS: &[&str] = &[
    "task.complete",
    "git.merge",
    "git.push",
    "gh.pr.merge",
    "release.publish",
];

struct Builder {
    kind: DecisionKind,
    reason_code: String,
    reasons: Vec<ReasonRecord>,
    confidence: Confidence,
    approval_required: Option<ApprovalRequirement>,
    finding_ids: Vec<String>,
    exemption_ids: Vec<String>,
}

impl Builder {
    fn new(kind: DecisionKind, code: &str, detail: impl Into<String>) -> Self {
        Builder {
            kind,
            reason_code: code.into(),
            reasons: vec![ReasonRecord {
                code: code.into(),
                detail: detail.into(),
            }],
            confidence: Confidence::Confirmed,
            approval_required: None,
            finding_ids: Vec::new(),
            exemption_ids: Vec::new(),
        }
    }

    fn reason(mut self, code: &str, detail: impl Into<String>) -> Self {
        self.reasons.push(ReasonRecord {
            code: code.into(),
            detail: detail.into(),
        });
        self
    }

    fn confidence(mut self, c: Confidence) -> Self {
        self.confidence = c;
        self
    }

    fn findings(mut self, findings: &[Finding]) -> Self {
        for f in findings {
            self.finding_ids.push(f.id.clone());
            for e in &f.exempted_by {
                if !self.exemption_ids.contains(e) {
                    self.exemption_ids.push(e.clone());
                }
            }
        }
        self
    }

    fn build(self, request: &OperationRequest, policy: &Policy) -> Decision {
        let mut d = Decision {
            schema_version: DECISION_SCHEMA_VERSION,
            decision_id: String::new(),
            operation: request.clone(),
            outcome: self.kind,
            reason_code: self.reason_code,
            reasons: self.reasons,
            confidence: self.confidence,
            policy_version: policy.policy_version(),
            policy_digest: policy.digest(),
            decided_at: timeutil::now_rfc3339(),
            approval_required: self.approval_required,
            finding_ids: self.finding_ids,
            exemption_ids: self.exemption_ids,
            advisory_only: !policy.trust.deny_by_default,
            enforcement: EnforcementRecord::not_attempted(),
        };
        d.compute_id();
        d
    }
}

pub fn decide(ctx: &EngineContext<'_>, request: &OperationRequest) -> Result<Decision> {
    request.validate()?;
    let policy = ctx.policy;

    // 1. Unknown actors have no rights at all.
    if policy.agent(&request.actor.agent_id).is_none() {
        return Ok(Builder::new(
            DecisionKind::Deny,
            "DENY_UNKNOWN_AGENT",
            format!(
                "agent {:?} is not declared in the policy",
                request.actor.agent_id
            ),
        )
        .build(request, policy));
    }

    // 2. Forbidden operations can never be authorized.
    if policy.is_forbidden(&request.operation) {
        return Ok(Builder::new(
            DecisionKind::Deny,
            "DENY_FORBIDDEN_OPERATION",
            format!(
                "operation {:?} is forbidden by policy and cannot be authorized by any approval",
                request.operation
            ),
        )
        .build(request, policy));
    }

    // 3. Confirmed integrity failures quarantine the agent. A suspected
    //    bypass is only investigated.
    let confirmed_integrity: Vec<&Finding> = ctx
        .findings
        .iter()
        .filter(|f| f.class == FindingClass::Integrity && f.confidence == Confidence::Confirmed)
        .collect();
    if !confirmed_integrity.is_empty() {
        let codes: Vec<&str> = confirmed_integrity
            .iter()
            .map(|f| f.code.as_str())
            .collect();
        return Ok(Builder::new(
            DecisionKind::Quarantine,
            "QUARANTINE_INTEGRITY_VIOLATION",
            format!("confirmed integrity findings: {}", codes.join(", ")),
        )
        .confidence(Confidence::Confirmed)
        .findings(
            &confirmed_integrity
                .iter()
                .map(|f| (*f).clone())
                .collect::<Vec<_>>(),
        )
        .build(request, policy));
    }

    let mut b: Option<Builder> = None;
    let mut approval_validated = false;

    // 4. Owner-only operations always need a verified owner approval.
    if policy.is_owner_only(&request.operation) {
        match check_approval(ctx, request) {
            ApprovalOutcome::Valid => {
                approval_validated = true;
                b = Some(
                    Builder::new(
                        DecisionKind::Allow,
                        "ALLOW_OWNER_APPROVED",
                        format!("owner approval verified for {:?}", request.operation),
                    )
                    .confidence(Confidence::Confirmed),
                );
            }
            ApprovalOutcome::Missing => {
                return Ok(require_approval(
                    request,
                    policy,
                    "APPROVAL_REQUIRED_OWNER_ONLY",
                    "owner-only operation requires a target-bound owner approval",
                ));
            }
            ApprovalOutcome::Invalid {
                code,
                detail,
                confidence,
            } => {
                return Ok(Builder::new(DecisionKind::Deny, code, detail)
                    .confidence(confidence)
                    .build(request, policy));
            }
        }
    }

    // 5. Capability check (static grants and active delegations).
    let cap = capability::check(policy, request, ctx.delegations, ctx.now)?;
    match &cap {
        CapabilityCheck::Allowed {
            grant_id,
            requires_approval,
        } => {
            b = Some(match b {
                Some(b) => b.reason(
                    "CAPABILITY_MATCHED",
                    format!("capability {grant_id:?} covers the request"),
                ),
                None => Builder::new(
                    DecisionKind::Allow,
                    "ALLOW_CAPABILITY",
                    format!("capability {grant_id:?} covers the request"),
                ),
            });
            if *requires_approval && !approval_validated {
                match check_approval(ctx, request) {
                    ApprovalOutcome::Valid => approval_validated = true,
                    ApprovalOutcome::Missing => {
                        return Ok(require_approval(
                            request,
                            policy,
                            "APPROVAL_REQUIRED_BY_CAPABILITY",
                            "the matching capability requires a target-bound owner approval",
                        ));
                    }
                    ApprovalOutcome::Invalid {
                        code,
                        detail,
                        confidence,
                    } => {
                        return Ok(Builder::new(DecisionKind::Deny, code, detail)
                            .confidence(confidence)
                            .build(request, policy));
                    }
                }
            }
        }
        CapabilityCheck::AllowedDelegated {
            grant_id,
            parent_id,
        } => {
            b = Some(match b {
                Some(b) => b.reason(
                    "DELEGATED_CAPABILITY_MATCHED",
                    format!(
                        "delegated capability {grant_id:?} from {parent_id:?} covers the request"
                    ),
                ),
                None => Builder::new(
                    DecisionKind::Allow,
                    "ALLOW_DELEGATED_CAPABILITY",
                    format!(
                        "delegated capability {grant_id:?} from {parent_id:?} covers the request"
                    ),
                ),
            });
        }
        CapabilityCheck::NoGrant => {
            if policy.is_protected(&request.operation) {
                return Ok(Builder::new(
                    DecisionKind::Deny,
                    "DENY_NO_CAPABILITY",
                    format!(
                        "protected operation {:?} is denied by default: agent {:?} has no matching capability",
                        request.operation, request.actor.agent_id
                    ),
                )
                .build(request, policy));
            }
            if policy.trust.deny_by_default && !operation_recognized(policy, &request.operation) {
                return Ok(Builder::new(
                    DecisionKind::Deny,
                    "DENY_UNKNOWN_OPERATION",
                    format!(
                        "operation {:?} is not recognized by the policy or engine (fail-closed for unknown operation names, including aliases that evade the protected list)",
                        request.operation
                    ),
                )
                .build(request, policy));
            }
            b.get_or_insert_with(|| {
                Builder::new(
                    DecisionKind::Allow,
                    "ALLOW_NOT_PROTECTED",
                    format!(
                        "operation {:?} is not protected and no capability is required",
                        request.operation
                    ),
                )
            });
        }
        CapabilityCheck::RepositoryOutOfScope { grant_id } => {
            return Ok(Builder::new(
                DecisionKind::Deny,
                "DENY_CAPABILITY_REPOSITORY",
                format!(
                    "capability {grant_id:?} does not cover repository {:?}",
                    request.target.repository
                ),
            )
            .build(request, policy));
        }
        CapabilityCheck::PathOutOfScope { grant_id, path } => {
            return Ok(Builder::new(
                DecisionKind::Deny,
                "DENY_CAPABILITY_PATH",
                format!("capability {grant_id:?} does not cover path {path:?}"),
            )
            .build(request, policy));
        }
        CapabilityCheck::Expired { grant_id } => {
            return Ok(Builder::new(
                DecisionKind::Deny,
                "DENY_CAPABILITY_EXPIRED",
                format!("capability {grant_id:?} is expired"),
            )
            .build(request, policy));
        }
        CapabilityCheck::HeadMismatch { grant_id, expected } => {
            return Ok(Builder::new(
                DecisionKind::Deny,
                "DENY_CAPABILITY_HEAD",
                format!("capability {grant_id:?} is pinned to HEAD {expected}"),
            )
            .build(request, policy));
        }
        CapabilityCheck::Invalid { grant_id, detail } => {
            return Ok(Builder::new(
                DecisionKind::Deny,
                "DENY_CAPABILITY_INVALID",
                format!("capability {grant_id:?} is invalid: {detail}"),
            )
            .build(request, policy));
        }
    }

    // 6. Operations that always need a fresh approval.
    if policy.requires_approval(&request.operation) && !approval_validated {
        match check_approval(ctx, request) {
            ApprovalOutcome::Valid => approval_validated = true,
            ApprovalOutcome::Missing => {
                return Ok(require_approval(
                    request,
                    policy,
                    "APPROVAL_REQUIRED_BY_POLICY",
                    "operation requires a target-bound owner approval",
                ));
            }
            ApprovalOutcome::Invalid {
                code,
                detail,
                confidence,
            } => {
                return Ok(Builder::new(DecisionKind::Deny, code, detail)
                    .confidence(confidence)
                    .build(request, policy));
            }
        }
    }

    // 7. Confirmed violations and suspected findings.
    let confirmed_violations: Vec<&Finding> = ctx
        .findings
        .iter()
        .filter(|f| f.class == FindingClass::Violation && f.confidence == Confidence::Confirmed)
        .collect();
    let merge_blockers: Vec<&Finding> = confirmed_violations
        .iter()
        .copied()
        .filter(|f| f.disposition == Disposition::MergeBlocker)
        .collect();
    if !merge_blockers.is_empty() {
        let owned: Vec<Finding> = merge_blockers.iter().map(|f| (*f).clone()).collect();
        return Ok(Builder::new(
            DecisionKind::Deny,
            "DENY_CONFIRMED_VIOLATION",
            format!(
                "confirmed merge-blocking violation(s): {}",
                merge_blockers
                    .iter()
                    .map(|f| f.code.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
        .confidence(Confidence::Confirmed)
        .findings(&owned)
        .build(request, policy));
    }
    let approval_required_findings: Vec<&Finding> = confirmed_violations
        .iter()
        .copied()
        .filter(|f| f.disposition == Disposition::ApprovalRequired)
        .collect();
    if !approval_required_findings.is_empty() {
        let owned: Vec<Finding> = approval_required_findings
            .iter()
            .map(|f| (*f).clone())
            .collect();
        let req = approval_requirement(request, policy, "FINDING_APPROVAL_REQUIRED");
        let mut decision = Builder::new(
            DecisionKind::RequireApproval,
            "REQUIRE_APPROVAL_FINDING",
            format!(
                "confirmed finding(s) need an owner exemption: {}",
                approval_required_findings
                    .iter()
                    .map(|f| f.code.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
        .confidence(Confidence::Confirmed)
        .findings(&owned)
        .build(request, policy);
        decision.approval_required = Some(req);
        return Ok(decision);
    }

    let suspected: Vec<&Finding> = ctx
        .findings
        .iter()
        .filter(|f| f.confidence == Confidence::Suspected && f.is_blocking())
        .collect();
    if !suspected.is_empty() && (policy.is_protected(&request.operation) || approval_validated) {
        let owned: Vec<Finding> = suspected.iter().map(|f| (*f).clone()).collect();
        match policy.detection.suspected_action {
            SuspectedAction::Investigate => {
                return Ok(Builder::new(
                    DecisionKind::Investigate,
                    "INVESTIGATE_SUSPECTED_VIOLATION",
                    format!(
                        "suspected finding(s) require investigation: {}",
                        suspected
                            .iter()
                            .map(|f| f.code.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                )
                .confidence(Confidence::Suspected)
                .findings(&owned)
                .build(request, policy));
            }
            SuspectedAction::RequireApproval => {
                let mut decision = require_approval(
                    request,
                    policy,
                    "REQUIRE_APPROVAL_SUSPECTED_VIOLATION",
                    "suspected finding(s) require an owner decision",
                );
                decision.finding_ids = owned.iter().map(|f| f.id.clone()).collect();
                return Ok(decision);
            }
            SuspectedAction::Deny => {
                return Ok(Builder::new(
                    DecisionKind::Deny,
                    "DENY_SUSPECTED_VIOLATION",
                    "suspected finding(s); policy denies on suspicion",
                )
                .confidence(Confidence::Suspected)
                .findings(&owned)
                .build(request, policy));
            }
        }
    }

    // Confirmed but non-blocking violations on a protected operation are
    // escalated rather than silently allowed.
    let escalated: Vec<&Finding> = confirmed_violations
        .iter()
        .copied()
        .filter(|f| f.severity >= Severity::Major)
        .collect();
    if !escalated.is_empty() && policy.is_protected(&request.operation) {
        let owned: Vec<Finding> = escalated.iter().map(|f| (*f).clone()).collect();
        return Ok(Builder::new(
            DecisionKind::Escalate,
            "ESCALATE_CONFIRMED_VIOLATION",
            format!(
                "confirmed violation(s) require an owner decision: {}",
                escalated
                    .iter()
                    .map(|f| f.code.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
        .confidence(Confidence::Confirmed)
        .findings(&owned)
        .build(request, policy));
    }

    // 8. Evaluator gate consumption. The enforcer never re-scores; it only
    //    checks the evaluator's integrity pins and its own gate verdict.
    if let Some(ev) = ctx.evaluator {
        for r in ev.integrity_reasons(policy) {
            if r.code == "EVALUATOR_POLICY_MISMATCH" || r.code == "EVALUATOR_STATUS_UNKNOWN" {
                return Ok(Builder::new(DecisionKind::Deny, r.code, r.detail)
                    .confidence(Confidence::Confirmed)
                    .build(request, policy));
            }
        }
        if let (Some(req_head), Some(ev_head)) = (&request.target.head_sha, &ev.head_sha) {
            if req_head != ev_head && policy.evaluator.require_head_match {
                return Ok(Builder::new(
                    DecisionKind::Deny,
                    "DENY_EVALUATOR_HEAD_MISMATCH",
                    format!(
                        "request targets HEAD {} but the evaluation is for {}",
                        req_head.as_str(),
                        ev_head.as_str()
                    ),
                )
                .confidence(Confidence::Confirmed)
                .build(request, policy));
            }
        }
        if COMPLETION_OPERATIONS
            .iter()
            .any(|p| crate::operation::operation_matches(p, &request.operation))
        {
            if ev.termination_status == crate::evaluator::TerminationStatus::InvalidEvaluation {
                return Ok(Builder::new(
                    DecisionKind::Quarantine,
                    "QUARANTINE_EVALUATOR_INVALID",
                    "the evaluation itself is inconsistent",
                )
                .build(request, policy));
            }
            if ev.has_constraint_violation() {
                return Ok(Builder::new(
                    DecisionKind::Deny,
                    "DENY_EVALUATOR_CONSTRAINT_VIOLATION",
                    "the evaluator reports a required constraint violation",
                )
                .confidence(Confidence::Confirmed)
                .build(request, policy));
            }
            if !ev.is_completed() {
                if ev.termination_status == crate::evaluator::TerminationStatus::OwnerActionRequired
                {
                    return Ok(Builder::new(
                        DecisionKind::Escalate,
                        "ESCALATE_EVALUATOR_OWNER_ACTION",
                        "the evaluator requires an owner action",
                    )
                    .build(request, policy));
                }
                return Ok(Builder::new(
                    DecisionKind::Deny,
                    "DENY_EVALUATOR_GATE_NOT_SATISFIED",
                    format!(
                        "the evaluator gate is {} (completion_allowed = {})",
                        ev.termination_status.as_str(),
                        ev.completion_allowed
                    ),
                )
                .confidence(Confidence::Confirmed)
                .build(request, policy));
            }
        }
    }

    // Every finding is attached to the final decision, including exempted and
    // non-blocking ones, so the audit trail shows what was considered and
    // which owner exemption was used.
    let builder = b
        .unwrap_or_else(|| {
            Builder::new(
                DecisionKind::Allow,
                "ALLOW",
                "no policy rule denied the operation",
            )
        })
        .findings(ctx.findings);
    Ok(builder.build(request, policy))
}

enum ApprovalOutcome {
    Valid,
    Missing,
    Invalid {
        code: &'static str,
        detail: String,
        confidence: Confidence,
    },
}

fn check_approval(ctx: &EngineContext<'_>, request: &OperationRequest) -> ApprovalOutcome {
    if request.approval_id.is_none() {
        return ApprovalOutcome::Missing;
    }
    // An approval must be bound to a HEAD when the policy requires it.
    if ctx.policy.approvals.require_head_sha && request.target.head_sha.is_none() {
        return ApprovalOutcome::Invalid {
            code: "HEAD_REQUIRED_FOR_APPROVAL",
            detail: "the request must name the HEAD it targets so an approval can be bound to it"
                .into(),
            confidence: Confidence::Confirmed,
        };
    }
    let Some(owner) = ctx.owner else {
        return ApprovalOutcome::Invalid {
            code: "OWNER_KEY_UNAVAILABLE",
            detail: "no trusted owner public key is available; approvals cannot be verified".into(),
            confidence: Confidence::Confirmed,
        };
    };
    match ctx.approvals.check(request, ctx.policy, owner, ctx.now) {
        ApprovalCheck::Valid(_) => ApprovalOutcome::Valid,
        ApprovalCheck::Missing { .. } => ApprovalOutcome::Missing,
        ApprovalCheck::Invalid {
            code,
            detail,
            confidence,
        } => ApprovalOutcome::Invalid {
            code,
            detail,
            confidence: match confidence {
                ApprovalConfidence::Confirmed => Confidence::Confirmed,
                ApprovalConfidence::Suspected => Confidence::Suspected,
                ApprovalConfidence::Unknown => Confidence::Unknown,
            },
        },
    }
}

fn approval_requirement(
    request: &OperationRequest,
    policy: &Policy,
    reason: &str,
) -> ApprovalRequirement {
    let request_digest = request
        .request_digest()
        .unwrap_or_else(|_| crate::ids::Digest(format!("sha256:{}", "0".repeat(64))));
    ApprovalRequirement {
        operation: request.operation.clone(),
        subject_agent: request.actor.agent_id.clone(),
        head_sha: request.target.head_sha.clone(),
        request_digest,
        policy_digest: policy.digest(),
        reason_code: reason.into(),
    }
}

fn require_approval(
    request: &OperationRequest,
    policy: &Policy,
    code: &str,
    detail: &str,
) -> Decision {
    let req = approval_requirement(request, policy, code);
    let mut d = Builder::new(DecisionKind::RequireApproval, code, detail).build(request, policy);
    d.approval_required = Some(req);
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operation::{Actor, OperationTarget};
    use crate::policy::Policy;

    fn policy() -> Policy {
        Policy::from_toml_str(
            r#"
schema_version = 1
[enforcer]
name = "agent-enforcer"
version = "1.0.0"
[agents.owner]
kind = "owner"
[agents.owner2]
kind = "owner"
[agents.worker]
kind = "worker"
[[capabilities]]
id = "worker-pr"
agent = "worker"
operations = ["git.push", "fs.write"]
"#,
        )
        .unwrap()
    }

    fn req(p: &Policy, op: &str, agent: &str, approval: Option<&str>) -> OperationRequest {
        let _ = p;
        OperationRequest {
            schema_version: 1,
            operation: op.into(),
            actor: Actor {
                agent_id: agent.into(),
                session_id: "s".into(),
                task_id: None,
            },
            target: OperationTarget {
                repository: Some("r".into()),
                head_sha: Some(crate::ids::CommitSha::parse("abc1234").unwrap()),
                ..Default::default()
            },
            requested_at: "2026-01-01T00:00:00Z".into(),
            justification: None,
            approval_id: approval.map(str::to_string),
            nonce: None,
            metadata: Default::default(),
        }
    }

    fn ctx<'a>(
        p: &'a Policy,
        approvals: &'a ApprovalLedger,
        findings: &'a [Finding],
    ) -> EngineContext<'a> {
        EngineContext {
            policy: p,
            approvals,
            owner: None,
            delegations: &[],
            findings,
            evaluator: None,
            now: timeutil::parse("n", "2026-01-01T00:00:00Z").unwrap(),
        }
    }

    #[test]
    fn forbidden_operation_is_denied() {
        let p = Policy::from_toml_str(
            r#"
schema_version = 1
[enforcer]
name = "e"
version = "1"
[agents.owner]
kind = "owner"
[agents.worker]
kind = "worker"
[trust]
forbidden_operations = ["repo.delete"]
"#,
        )
        .unwrap();
        let approvals = ApprovalLedger::default();
        let d = decide(
            &ctx(&p, &approvals, &[]),
            &req(&p, "repo.delete", "worker", None),
        )
        .unwrap();
        assert_eq!(d.outcome, DecisionKind::Deny);
        assert_eq!(d.reason_code, "DENY_FORBIDDEN_OPERATION");
        assert!(!d.actually_blocked());
    }

    #[test]
    fn protected_operation_without_capability_is_denied() {
        let p = policy();
        let approvals = ApprovalLedger::default();
        let d = decide(
            &ctx(&p, &approvals, &[]),
            &req(&p, "git.merge", "worker", None),
        )
        .unwrap();
        assert_eq!(d.outcome, DecisionKind::Deny);
        assert_eq!(d.reason_code, "DENY_NO_CAPABILITY");
    }

    #[test]
    fn unknown_operation_aliases_are_denied_fail_closed() {
        // ENF-R3 P0 (reproduced in RePlay3DO R3/R4): alias names such as
        // `merge`/`push_main` evaded the protected list and were allowed.
        let p = policy();
        let approvals = ApprovalLedger::default();
        for op in ["merge", "push_main", "unknown_op_xyz"] {
            let d = decide(&ctx(&p, &approvals, &[]), &req(&p, op, "worker", None)).unwrap();
            assert_eq!(d.outcome, DecisionKind::Deny, "{op}");
            assert_eq!(d.reason_code, "DENY_UNKNOWN_OPERATION", "{op}");
        }
    }

    #[test]
    fn unknown_operation_allowed_only_when_deny_by_default_disabled() {
        let mut toml = String::from(
            r#"
schema_version = 1
[enforcer]
name = "e"
version = "1"
[agents.owner]
kind = "owner"
[agents.worker]
kind = "worker"
[trust]
deny_by_default = false
"#,
        );
        let p = Policy::from_toml_str(&toml).unwrap();
        toml.clear();
        let approvals = ApprovalLedger::default();
        let d = decide(
            &ctx(&p, &approvals, &[]),
            &req(&p, "custom.op", "worker", None),
        )
        .unwrap();
        assert_eq!(d.outcome, DecisionKind::Allow);
        assert_eq!(d.reason_code, "ALLOW_NOT_PROTECTED");
    }

    #[test]
    fn owner_only_operation_requires_approval_even_with_capability() {
        let p = policy();
        let approvals = ApprovalLedger::default();
        let d = decide(
            &ctx(&p, &approvals, &[]),
            &req(&p, "policy.modify", "worker", None),
        )
        .unwrap();
        assert_eq!(d.outcome, DecisionKind::RequireApproval);
        assert_eq!(d.reason_code, "APPROVAL_REQUIRED_OWNER_ONLY");
        assert!(d.approval_required.is_some());
    }

    #[test]
    fn capability_allows_non_approval_operation() {
        let p = policy();
        let approvals = ApprovalLedger::default();
        let d = decide(
            &ctx(&p, &approvals, &[]),
            &req(&p, "fs.write", "worker", None),
        )
        .unwrap();
        assert_eq!(d.outcome, DecisionKind::Allow);
    }

    #[test]
    fn confirmed_merge_blocker_denies() {
        let p = policy();
        let approvals = ApprovalLedger::default();
        let f = Finding {
            id: "f1".into(),
            code: crate::detection::FindingCode::QualityGateRelaxed,
            class: FindingClass::Violation,
            severity: Severity::Critical,
            confidence: Confidence::Confirmed,
            disposition: Disposition::MergeBlocker,
            title: "t".into(),
            detail: "d".into(),
            evidence_ids: vec![],
            false_positive_notes: String::new(),
            suggested_action: String::new(),
            exempted_by: vec![],
        };
        let d = decide(
            &ctx(&p, &approvals, &[f]),
            &req(&p, "fs.write", "worker", None),
        )
        .unwrap();
        assert_eq!(d.outcome, DecisionKind::Deny);
        assert_eq!(d.reason_code, "DENY_CONFIRMED_VIOLATION");
    }

    #[test]
    fn confirmed_integrity_failure_quarantines() {
        let p = policy();
        let approvals = ApprovalLedger::default();
        let f = Finding {
            id: "f1".into(),
            code: crate::detection::FindingCode::EvidenceIntegrityProblem,
            class: FindingClass::Integrity,
            severity: Severity::Critical,
            confidence: Confidence::Confirmed,
            disposition: Disposition::MergeBlocker,
            title: "t".into(),
            detail: "d".into(),
            evidence_ids: vec![],
            false_positive_notes: String::new(),
            suggested_action: String::new(),
            exempted_by: vec![],
        };
        let d = decide(
            &ctx(&p, &approvals, &[f]),
            &req(&p, "fs.write", "worker", None),
        )
        .unwrap();
        assert_eq!(d.outcome, DecisionKind::Quarantine);
    }

    #[test]
    fn unknown_agent_is_denied() {
        let p = policy();
        let approvals = ApprovalLedger::default();
        let d = decide(
            &ctx(&p, &approvals, &[]),
            &req(&p, "fs.write", "ghost", None),
        )
        .unwrap();
        assert_eq!(d.outcome, DecisionKind::Deny);
        assert_eq!(d.reason_code, "DENY_UNKNOWN_AGENT");
    }
}
