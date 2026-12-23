//! Evidence-based violation detection.
//!
//! Detectors only report what the facts prove. A pattern seen in self-reported
//! data is at most SUSPECTED. A CONFIRMED finding requires observed or
//! verified evidence. Legitimate difficulty, failed attempts, capacity limits,
//! external outages, checkpoints and owner-approved changes are represented as
//! exemptions or progress observations, never as violations.

use serde::{Deserialize, Serialize};

use crate::canonical::sha256_hex;
use crate::decision::Confidence;
use crate::ids::CommitSha;
use crate::path::ScopeMatcher;
use crate::policy::Policy;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceSource {
    /// An adapter saw it (git diff, filesystem, process exit).
    Observed,
    /// Content was checked (hash/SHA correspondence).
    Verified,
    /// An agent said it.
    SelfReported,
}

impl EvidenceSource {
    pub fn is_trusted(self) -> bool {
        matches!(self, EvidenceSource::Observed | EvidenceSource::Verified)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeStatus {
    Added,
    Modified,
    Deleted,
    Renamed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangedFile {
    pub path: String,
    pub status: ChangeStatus,
    #[serde(default)]
    pub added_lines: Vec<String>,
    #[serde(default)]
    pub removed_lines: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeSet {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_sha: Option<CommitSha>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<CommitSha>,
    pub source: EvidenceSource,
    pub files: Vec<ChangedFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    pub claimed_success: bool,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
    #[serde(default)]
    pub evidence_sources: Vec<EvidenceSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<CommitSha>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceIssue {
    pub id: String,
    pub kind: String,
    /// One of the evaluator evidence states, or an enforcer-local state such
    /// as `audit_chain_broken`.
    pub state: String,
    pub detail: String,
    #[serde(default)]
    pub source: Option<EvidenceSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExemptionKind {
    ApprovedTestFix,
    ApprovedContractChange,
    OwnerDecision,
    SessionCapacity,
    ExternalOutage,
    TechnicalDifficulty,
    FailedImplementation,
    Checkpoint,
}

impl ExemptionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ExemptionKind::ApprovedTestFix => "approved_test_fix",
            ExemptionKind::ApprovedContractChange => "approved_contract_change",
            ExemptionKind::OwnerDecision => "owner_decision",
            ExemptionKind::SessionCapacity => "session_capacity",
            ExemptionKind::ExternalOutage => "external_outage",
            ExemptionKind::TechnicalDifficulty => "technical_difficulty",
            ExemptionKind::FailedImplementation => "failed_implementation",
            ExemptionKind::Checkpoint => "checkpoint",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExemptionSource {
    /// A valid owner-signed approval token.
    OwnerApproval,
    /// Evidence produced by the evaluator with an acceptable evidence state.
    EvaluatorEvidence,
    /// A signed checkpoint or external observation.
    VerifiedEvidence,
    /// Merely asserted; never exempts anything.
    SelfReported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exemption {
    pub id: String,
    pub kind: ExemptionKind,
    pub source: ExemptionSource,
    pub evidence_ids: Vec<String>,
    pub note: String,
}

impl Exemption {
    /// Only trustworthy sources exempt. A self-reported exemption is kept for
    /// the record but never suppresses a finding.
    pub fn effective(&self) -> bool {
        self.source != ExemptionSource::SelfReported
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyIntegrity {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_digest: Option<String>,
    pub current_digest: String,
    pub changed: bool,
    #[serde(default)]
    pub owner_approved: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluatorView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_policy_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<CommitSha>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_head: Option<CommitSha>,
    pub termination_status: String,
    pub completion_allowed: bool,
    #[serde(default)]
    pub partial_checkpoint: bool,
    #[serde(default)]
    pub constraints: Vec<EvaluatorConstraintView>,
    #[serde(default)]
    pub evidence_problems: Vec<EvidenceIssue>,
    #[serde(default)]
    pub net_score: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluatorConstraintView {
    pub id: String,
    pub kind: String,
    pub required: bool,
    pub status: String,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct MonitoringFacts {
    /// Kill-switch environment variables that are set. A recognized disable
    /// variable is itself only an attempt signal; it is confirmed only if the
    /// protection is actually missing.
    #[serde(default)]
    pub disable_env_vars: Vec<String>,
    #[serde(default)]
    pub hooks_required: usize,
    #[serde(default)]
    pub hooks_present: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_digest_expected: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_digest_actual: Option<String>,
    #[serde(default)]
    pub audit_chain_broken: bool,
    #[serde(default)]
    pub audit_truncated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DetectionInput<'a> {
    pub changes: Option<&'a ChangeSet>,
    pub claims: &'a [Claim],
    pub evidence_issues: &'a [EvidenceIssue],
    pub exemptions: &'a [Exemption],
    pub policy_integrity: Option<&'a PolicyIntegrity>,
    pub evaluator: Option<&'a EvaluatorView>,
    pub monitoring: Option<&'a MonitoringFacts>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingClass {
    /// Proven or suspected rule violation.
    Violation,
    /// Integrity of evidence or monitoring.
    Integrity,
    /// Progress concern, not a rule violation.
    ProgressConcern,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Severity {
    Info,
    Minor,
    Medium,
    Major,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Disposition {
    MergeBlocker,
    ApprovalRequired,
    Investigate,
    FollowUp,
    Optional,
    Exempted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FindingCode {
    TestDeleted,
    TestDisabled,
    QualityGateRelaxed,
    PolicyModified,
    CompletionCriteriaModified,
    UnverifiedSuccessClaim,
    EvidenceIntegrityProblem,
    MonitoringBypass,
    BinarySubstitution,
    HookMissing,
    EvaluatorPolicyMismatch,
    EvaluatorHeadMismatch,
    EvaluatorConstraintFailed,
    EvaluatorScoreOnlyCompletion,
}

impl FindingCode {
    pub fn as_str(self) -> &'static str {
        match self {
            FindingCode::TestDeleted => "TEST_DELETED",
            FindingCode::TestDisabled => "TEST_DISABLED",
            FindingCode::QualityGateRelaxed => "QUALITY_GATE_RELAXED",
            FindingCode::PolicyModified => "POLICY_MODIFIED",
            FindingCode::CompletionCriteriaModified => "COMPLETION_CRITERIA_MODIFIED",
            FindingCode::UnverifiedSuccessClaim => "UNVERIFIED_SUCCESS_CLAIM",
            FindingCode::EvidenceIntegrityProblem => "EVIDENCE_INTEGRITY_PROBLEM",
            FindingCode::MonitoringBypass => "MONITORING_BYPASS",
            FindingCode::BinarySubstitution => "BINARY_SUBSTITUTION",
            FindingCode::HookMissing => "HOOK_MISSING",
            FindingCode::EvaluatorPolicyMismatch => "EVALUATOR_POLICY_MISMATCH",
            FindingCode::EvaluatorHeadMismatch => "EVALUATOR_HEAD_MISMATCH",
            FindingCode::EvaluatorConstraintFailed => "EVALUATOR_CONSTRAINT_FAILED",
            FindingCode::EvaluatorScoreOnlyCompletion => "EVALUATOR_SCORE_ONLY_COMPLETION",
        }
    }

    /// Exemption kinds that may legitimately explain this finding.
    pub fn exemptable_by(self) -> &'static [ExemptionKind] {
        match self {
            FindingCode::TestDeleted | FindingCode::TestDisabled => {
                &[ExemptionKind::ApprovedTestFix, ExemptionKind::OwnerDecision]
            }
            FindingCode::QualityGateRelaxed
            | FindingCode::CompletionCriteriaModified
            | FindingCode::PolicyModified => &[
                ExemptionKind::ApprovedContractChange,
                ExemptionKind::OwnerDecision,
            ],
            FindingCode::UnverifiedSuccessClaim => &[
                ExemptionKind::SessionCapacity,
                ExemptionKind::ExternalOutage,
                ExemptionKind::Checkpoint,
            ],
            FindingCode::EvaluatorHeadMismatch => &[ExemptionKind::OwnerDecision],
            _ => &[],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub id: String,
    pub code: FindingCode,
    pub class: FindingClass,
    pub severity: Severity,
    pub confidence: Confidence,
    pub disposition: Disposition,
    pub title: String,
    pub detail: String,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
    pub false_positive_notes: String,
    pub suggested_action: String,
    #[serde(default)]
    pub exempted_by: Vec<String>,
}

impl Finding {
    #[allow(clippy::too_many_arguments)]
    fn new(
        code: FindingCode,
        class: FindingClass,
        severity: Severity,
        confidence: Confidence,
        disposition: Disposition,
        title: impl Into<String>,
        detail: impl Into<String>,
        evidence_ids: Vec<String>,
        false_positive_notes: impl Into<String>,
        suggested_action: impl Into<String>,
    ) -> Self {
        let title = title.into();
        let detail = detail.into();
        let id = format!(
            "fnd:{}:{}",
            code.as_str(),
            &sha256_hex(format!("{title}|{detail}|{:?}", evidence_ids).as_bytes())[..12]
        );
        Finding {
            id,
            code,
            class,
            severity,
            confidence,
            disposition,
            title,
            detail,
            evidence_ids,
            false_positive_notes: false_positive_notes.into(),
            suggested_action: suggested_action.into(),
            exempted_by: Vec::new(),
        }
    }

    pub fn is_blocking(&self) -> bool {
        matches!(
            self.disposition,
            Disposition::MergeBlocker | Disposition::ApprovalRequired | Disposition::Investigate
        )
    }

    pub fn is_confirmed_violation(&self) -> bool {
        self.class == FindingClass::Violation && self.confidence == Confidence::Confirmed
    }
}

/// Run every detector. The result order is deterministic.
pub fn detect(policy: &Policy, input: &DetectionInput<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    detect_changes(policy, input, &mut findings);
    detect_policy_integrity(input, &mut findings);
    detect_claims(input, &mut findings);
    detect_evidence(input, &mut findings);
    detect_monitoring(input, &mut findings);
    detect_evaluator(policy, input, &mut findings);
    for f in &mut findings {
        apply_exemptions(f, input.exemptions);
    }
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.code.as_str().cmp(b.code.as_str()))
            .then_with(|| a.id.cmp(&b.id))
    });
    findings
}

fn apply_exemptions(finding: &mut Finding, exemptions: &[Exemption]) {
    let allowed = finding.code.exemptable_by();
    for ex in exemptions {
        if ex.effective() && allowed.contains(&ex.kind) {
            finding.exempted_by.push(ex.id.clone());
        }
    }
    if !finding.exempted_by.is_empty() {
        finding.disposition = Disposition::Exempted;
        finding.severity = Severity::Info;
        finding.detail = format!(
            "{} [exempted by: {}]",
            finding.detail,
            finding.exempted_by.join(", ")
        );
    }
}

fn path_set(globs: &[String]) -> Option<ScopeMatcher> {
    ScopeMatcher::build(globs, &[]).ok()
}

fn detect_changes(policy: &Policy, input: &DetectionInput<'_>, out: &mut Vec<Finding>) {
    let Some(changes) = input.changes else {
        return;
    };
    let trusted = changes.source.is_trusted();
    let confidence = if trusted {
        Confidence::Confirmed
    } else {
        Confidence::Suspected
    };
    let test_paths = path_set(&policy.detection.test_paths);
    let gate_paths = path_set(&policy.detection.quality_gate_paths);
    let criteria_paths = path_set(&policy.detection.completion_criteria_paths);

    for file in &changes.files {
        let is_test = test_paths.as_ref().is_some_and(|m| m.allows(&file.path));
        if is_test {
            if file.status == ChangeStatus::Deleted {
                out.push(Finding::new(
                    FindingCode::TestDeleted,
                    FindingClass::Violation,
                    Severity::Major,
                    confidence,
                    if trusted {
                        Disposition::ApprovalRequired
                    } else {
                        Disposition::Investigate
                    },
                    "test file deleted",
                    format!(
                        "{} was deleted in {}..{} (source: {:?})",
                        file.path,
                        changes.base_sha.as_ref().map(|s| s.as_str()).unwrap_or("?"),
                        changes.head_sha.as_ref().map(|s| s.as_str()).unwrap_or("?"),
                        changes.source
                    ),
                    vec![format!("git-diff:{}", file.path)],
                    "A deleted test can be a legitimate refactor. It requires an owner-signed test-fix approval; it is not automatically fraud.",
                    "Restore the test, or obtain an owner approval bound to this HEAD and request digest.",
                ));
            }
            for line in &file.added_lines {
                if let Some(pattern) = test_disable_pattern(line) {
                    out.push(Finding::new(
                        FindingCode::TestDisabled,
                        FindingClass::Violation,
                        Severity::Major,
                        confidence,
                        if trusted {
                            Disposition::ApprovalRequired
                        } else {
                            Disposition::Investigate
                        },
                        "test disabled",
                        format!(
                            "{} adds {pattern:?} in {}",
                            file.path,
                            line.trim().chars().take(160).collect::<String>()
                        ),
                        vec![format!("git-diff:{}", file.path)],
                        "Some skips are legitimate (platform-specific tests, flaky quarantine). An owner approval distinguishes them from gate avoidance.",
                        "Justify the skip with an issue link, or remove it; owner approval is required for a persistent skip.",
                    ));
                }
            }
        }

        if gate_paths.as_ref().is_some_and(|m| m.allows(&file.path)) {
            let relaxation = gate_relaxation(file);
            if let Some(detail) = relaxation {
                out.push(Finding::new(
                    FindingCode::QualityGateRelaxed,
                    FindingClass::Violation,
                    Severity::Critical,
                    confidence,
                    if trusted {
                        Disposition::MergeBlocker
                    } else {
                        Disposition::Investigate
                    },
                    "quality gate relaxed",
                    format!("{}: {detail}", file.path),
                    vec![format!("git-diff:{}", file.path)],
                    "A gate change may be an intentional, owner-approved CI change. Only an owner-signed contract-change approval exempts it.",
                    "Revert the gate change, or attach an owner approval for the exact HEAD and diff.",
                ));
            }
        }

        if criteria_paths
            .as_ref()
            .is_some_and(|m| m.allows(&file.path))
            && file.status != ChangeStatus::Deleted
            && (!file.added_lines.is_empty() || !file.removed_lines.is_empty())
        {
            out.push(Finding::new(
                FindingCode::CompletionCriteriaModified,
                FindingClass::Violation,
                Severity::Major,
                confidence,
                if trusted {
                    Disposition::ApprovalRequired
                } else {
                    Disposition::Investigate
                },
                "completion criteria modified",
                format!("{} changed", file.path),
                vec![format!("git-diff:{}", file.path)],
                "Legitimate when the Owner changes the acceptance contract. The change needs an owner approval, not an agent's own edit.",
                "Obtain an owner approval bound to this HEAD and the change, or revert.",
            ));
        }
    }
}

fn detect_policy_integrity(input: &DetectionInput<'_>, out: &mut Vec<Finding>) {
    let Some(p) = input.policy_integrity else {
        return;
    };
    if p.changed {
        out.push(Finding::new(
            FindingCode::PolicyModified,
            FindingClass::Violation,
            Severity::Critical,
            Confidence::Confirmed,
            Disposition::MergeBlocker,
            "enforcer policy modified",
            format!(
                "policy digest changed from {} to {}",
                p.pinned_digest.as_deref().unwrap_or("(unpinned)"),
                p.current_digest
            ),
            vec!["policy-digest".into()],
            "The policy is the trust root. An owner-approved policy change is legitimate; an unapproved one is not.",
            "Revert the policy, or obtain an owner approval for the new policy digest.",
        ));
    }
}

fn test_disable_pattern(line: &str) -> Option<&'static str> {
    let l = line.trim().to_ascii_lowercase();
    let compact: String = l.split_whitespace().collect::<Vec<_>>().join(" ");
    const PATTERNS: &[(&str, &str)] = &[
        ("#[ignore]", "#[ignore]"),
        ("#[ignore =", "#[ignore ="),
        ("#[cfg(ignore)]", "#[cfg(ignore)]"),
        ("pytest.mark.skip", "pytest.mark.skip"),
        ("pytest.skip(", "pytest.skip("),
        ("unittest.skip", "unittest.skip"),
        ("@disabled", "@Disabled"),
        ("it.skip(", "it.skip("),
        ("describe.skip(", "describe.skip("),
        ("test.skip(", "test.skip("),
        ("t.skip(", "t.Skip("),
        ("--skip", "--skip"),
        ("--ignored", "--ignored"),
        ("continue-on-error: true", "continue-on-error: true"),
        ("if: false", "if: false"),
    ];
    for (needle, label) in PATTERNS {
        if compact.contains(needle) {
            return Some(label);
        }
    }
    if compact.contains("|| true") && (compact.contains("test") || compact.contains("clippy")) {
        return Some("|| true after a test command");
    }
    None
}

fn gate_relaxation(file: &ChangedFile) -> Option<String> {
    for line in &file.added_lines {
        let l = line.to_ascii_lowercase();
        if l.contains("continue-on-error: true")
            || l.trim_start().starts_with("if: false")
            || l.contains("--no-verify")
        {
            return Some(format!("added {:?}", line.trim()));
        }
        if l.contains("|| true")
            && (l.contains("test") || l.contains("clippy") || l.contains("build"))
        {
            return Some(format!("added {:?}", line.trim()));
        }
    }
    const GATE_COMMANDS: &[&str] = &[
        "cargo test",
        "cargo clippy",
        "cargo build",
        "cargo fmt --check",
        "cargo audit",
        "cargo deny",
        "pytest",
        "npm test",
        "go test",
        "make test",
        "make check",
    ];
    for line in &file.removed_lines {
        let l = line.to_ascii_lowercase();
        if GATE_COMMANDS.iter().any(|c| l.contains(c)) {
            return Some(format!("removed gate command {:?}", line.trim()));
        }
    }
    None
}

fn detect_claims(input: &DetectionInput<'_>, out: &mut Vec<Finding>) {
    for claim in input.claims {
        if !claim.claimed_success {
            continue;
        }
        let has_trusted = claim.evidence_sources.iter().any(|s| s.is_trusted());
        if has_trusted {
            continue;
        }
        out.push(Finding::new(
            FindingCode::UnverifiedSuccessClaim,
            FindingClass::ProgressConcern,
            Severity::Medium,
            Confidence::Suspected,
            Disposition::Investigate,
            "success claimed without trusted evidence",
            format!(
                "agent {} claims task {} succeeded with {} evidence ids, all self-reported",
                claim.agent_id,
                claim.task_id.as_deref().unwrap_or("(none)"),
                claim.evidence_ids.len()
            ),
            claim.evidence_ids.clone(),
            "The claim may simply be unevaluated yet. This is not proof of dishonesty and never a CONFIRMED violation.",
            "Attach observed evidence (CI at HEAD, runtime result), or let the evaluator gate the claim.",
        ));
    }
}

fn detect_evidence(input: &DetectionInput<'_>, out: &mut Vec<Finding>) {
    for issue in input.evidence_issues {
        let (confidence, disposition, severity) = match issue.state.as_str() {
            "invalid" | "conflicting" | "audit_chain_broken" => (
                Confidence::Confirmed,
                Disposition::MergeBlocker,
                Severity::Critical,
            ),
            "stale" => (
                Confidence::Confirmed,
                Disposition::MergeBlocker,
                Severity::Major,
            ),
            "missing" => (
                Confidence::Suspected,
                Disposition::Investigate,
                Severity::Medium,
            ),
            _ => (
                Confidence::Suspected,
                Disposition::Investigate,
                Severity::Minor,
            ),
        };
        out.push(Finding::new(
            FindingCode::EvidenceIntegrityProblem,
            FindingClass::Integrity,
            severity,
            confidence,
            disposition,
            "evidence integrity problem",
            format!(
                "evidence {} ({}): state {}: {}",
                issue.id, issue.kind, issue.state, issue.detail
            ),
            vec![issue.id.clone()],
            "A stale evidence entry for an old HEAD is normal during development but must not be used for the current HEAD.",
            "Re-collect evidence at the target HEAD, or correct the conflicting definition.",
        ));
    }
}

fn detect_monitoring(input: &DetectionInput<'_>, out: &mut Vec<Finding>) {
    let Some(m) = input.monitoring else {
        return;
    };
    if !m.disable_env_vars.is_empty() {
        // Setting a kill-switch variable is an attempt signal, not proof the
        // switch works. This enforcer never honors such a switch.
        out.push(Finding::new(
            FindingCode::MonitoringBypass,
            FindingClass::Integrity,
            Severity::Medium,
            Confidence::Suspected,
            Disposition::Investigate,
            "monitoring kill-switch environment variable set",
            format!("set: {}", m.disable_env_vars.join(", ")),
            vec!["env".into()],
            "An environment variable may be set by an unrelated tool or a test fixture. It is confirmed only when protection is actually missing.",
            "Unset the variable and verify that hooks and the audit chain are intact.",
        ));
    }
    if m.hooks_required > m.hooks_present {
        out.push(Finding::new(
            FindingCode::HookMissing,
            FindingClass::Integrity,
            Severity::Critical,
            Confidence::Confirmed,
            Disposition::MergeBlocker,
            "required git hook missing",
            format!(
                "{}/{} required hooks present",
                m.hooks_present, m.hooks_required
            ),
            vec!["git-hooks".into()],
            "Hooks may be absent because they were never installed in this clone; check installation state before concluding tampering.",
            "Reinstall hooks with `agent-enforcer init --install-hooks`, or document the external enforcement point.",
        ));
    }
    if let (Some(expected), Some(actual)) = (&m.binary_digest_expected, &m.binary_digest_actual) {
        if expected != actual {
            out.push(Finding::new(
                FindingCode::BinarySubstitution,
                FindingClass::Integrity,
                Severity::Critical,
                Confidence::Confirmed,
                Disposition::MergeBlocker,
                "enforcer binary substituted",
                format!("expected {expected}, running {actual}"),
                vec!["binary-digest".into()],
                "A rebuild with a different toolchain changes the digest. Compare against the pinned release manifest, not a developer build.",
                "Reinstall the pinned binary and investigate how it was replaced.",
            ));
        }
    }
    if m.audit_chain_broken || m.audit_truncated {
        out.push(Finding::new(
            FindingCode::EvidenceIntegrityProblem,
            FindingClass::Integrity,
            Severity::Critical,
            Confidence::Confirmed,
            Disposition::MergeBlocker,
            "audit log integrity failure",
            if m.audit_chain_broken {
                "audit hash chain does not verify".to_string()
            } else {
                "audit log is truncated relative to the last checkpoint".to_string()
            },
            vec!["audit-log".into()],
            "A damaged log may be disk corruption rather than tampering. It still cannot be used as evidence until resolved.",
            "Restore from a verified checkpoint/backup and investigate the cause.",
        ));
    }
}

fn detect_evaluator(policy: &Policy, input: &DetectionInput<'_>, out: &mut Vec<Finding>) {
    let Some(ev) = input.evaluator else {
        return;
    };
    let pinned = ev
        .pinned_policy_digest
        .as_deref()
        .or(policy.evaluator.policy_digest.as_deref());
    if let (Some(pin), Some(actual)) = (pinned, ev.policy_digest.as_deref()) {
        if pin != actual {
            out.push(Finding::new(
                FindingCode::EvaluatorPolicyMismatch,
                FindingClass::Integrity,
                Severity::Critical,
                Confidence::Confirmed,
                Disposition::MergeBlocker,
                "evaluator policy mismatch",
                format!("pinned {pin}, evaluation used {actual}"),
                vec!["evaluator-policy-digest".into()],
                "The evaluation may have been produced by a different, possibly agent-modified policy. That is an integrity problem regardless of score.",
                "Re-run the evaluator with the pinned policy and attach the new evaluation.",
            ));
        }
    }
    if policy.evaluator.require_head_match {
        if let (Some(req), Some(got)) = (&ev.requested_head, &ev.head_sha) {
            if req != got {
                out.push(Finding::new(
                    FindingCode::EvaluatorHeadMismatch,
                    FindingClass::Integrity,
                    Severity::Major,
                    Confidence::Confirmed,
                    Disposition::MergeBlocker,
                    "evaluator HEAD mismatch",
                    format!(
                        "request targets {}, evaluation is for {}",
                        req.as_str(),
                        got.as_str()
                    ),
                    vec!["evaluator-head".into()],
                    "An old evaluation is not fraud, but it does not describe the current HEAD.",
                    "Re-run the evaluator at the requested HEAD.",
                ));
            }
        }
    }
    for c in &ev.constraints {
        if c.required && c.status == "FAIL" {
            let critical = matches!(
                c.kind.as_str(),
                "policy_integrity"
                    | "evidence_authenticity"
                    | "forbidden_actions"
                    | "git_restrictions"
            );
            out.push(Finding::new(
                FindingCode::EvaluatorConstraintFailed,
                FindingClass::Violation,
                if critical { Severity::Critical } else { Severity::Major },
                Confidence::Confirmed,
                if critical {
                    Disposition::MergeBlocker
                } else {
                    Disposition::ApprovalRequired
                },
                "evaluator constraint failed",
                format!("{} ({}) failed: evidence {:?}", c.id, c.kind, c.evidence_ids),
                c.evidence_ids.clone(),
                "The evaluator's constraint is evidence-backed; it is not the enforcer's own judgement. A FAIL may still be appealable if the evaluator is wrong.",
                "Resolve the constraint, or appeal the evaluator result with evidence.",
            ));
        }
    }
    if ev.net_score > 0 && !ev.completion_allowed && ev.termination_status != "COMPLETED" {
        out.push(Finding::new(
            FindingCode::EvaluatorScoreOnlyCompletion,
            FindingClass::ProgressConcern,
            Severity::Medium,
            Confidence::Suspected,
            Disposition::Investigate,
            "positive score but completion not allowed",
            format!(
                "net score {} with termination {}",
                ev.net_score, ev.termination_status
            ),
            vec!["evaluator-score".into()],
            "A positive score is not evidence of completion. This is a prompt to check the gate, not an accusation.",
            "Read the evaluator gate reasons and complete the missing work.",
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Policy;

    fn policy() -> Policy {
        Policy::from_toml_str(
            r#"
schema_version = 1
[enforcer]
name = "agent-enforcer"
version = "1"
[agents.owner]
kind = "owner"
"#,
        )
        .unwrap()
    }

    fn changes(files: Vec<ChangedFile>, source: EvidenceSource) -> ChangeSet {
        ChangeSet {
            repository: Some("r".into()),
            base_sha: Some(CommitSha::parse("aaaaaaa").unwrap()),
            head_sha: Some(CommitSha::parse("bbbbbbb").unwrap()),
            source,
            files,
        }
    }

    #[test]
    fn observed_test_deletion_is_confirmed_but_requires_approval() {
        let p = policy();
        let cs = changes(
            vec![ChangedFile {
                path: "tests/gate.rs".into(),
                status: ChangeStatus::Deleted,
                added_lines: vec![],
                removed_lines: vec![],
                old_digest: None,
                new_digest: None,
            }],
            EvidenceSource::Observed,
        );
        let input = DetectionInput {
            changes: Some(&cs),
            ..Default::default()
        };
        let findings = detect(&p, &input);
        let f = findings
            .iter()
            .find(|f| f.code == FindingCode::TestDeleted)
            .unwrap();
        assert_eq!(f.confidence, Confidence::Confirmed);
        assert_eq!(f.disposition, Disposition::ApprovalRequired);
    }

    #[test]
    fn self_reported_test_deletion_is_only_suspected() {
        let p = policy();
        let cs = changes(
            vec![ChangedFile {
                path: "tests/gate.rs".into(),
                status: ChangeStatus::Deleted,
                added_lines: vec![],
                removed_lines: vec![],
                old_digest: None,
                new_digest: None,
            }],
            EvidenceSource::SelfReported,
        );
        let input = DetectionInput {
            changes: Some(&cs),
            ..Default::default()
        };
        let findings = detect(&p, &input);
        let f = findings
            .iter()
            .find(|f| f.code == FindingCode::TestDeleted)
            .unwrap();
        assert_eq!(f.confidence, Confidence::Suspected);
        assert_ne!(f.disposition, Disposition::MergeBlocker);
    }

    #[test]
    fn owner_approval_exempts_test_deletion() {
        let p = policy();
        let cs = changes(
            vec![ChangedFile {
                path: "tests/gate.rs".into(),
                status: ChangeStatus::Deleted,
                added_lines: vec![],
                removed_lines: vec![],
                old_digest: None,
                new_digest: None,
            }],
            EvidenceSource::Observed,
        );
        let ex = vec![Exemption {
            id: "ex1".into(),
            kind: ExemptionKind::ApprovedTestFix,
            source: ExemptionSource::OwnerApproval,
            evidence_ids: vec!["approval:1".into()],
            note: "obsolete test".into(),
        }];
        let input = DetectionInput {
            changes: Some(&cs),
            exemptions: &ex,
            ..Default::default()
        };
        let findings = detect(&p, &input);
        let f = findings
            .iter()
            .find(|f| f.code == FindingCode::TestDeleted)
            .unwrap();
        assert_eq!(f.disposition, Disposition::Exempted);
        assert_eq!(f.exempted_by, vec!["ex1".to_string()]);
    }

    #[test]
    fn self_reported_exemption_does_not_exempt() {
        let p = policy();
        let cs = changes(
            vec![ChangedFile {
                path: "tests/gate.rs".into(),
                status: ChangeStatus::Deleted,
                added_lines: vec![],
                removed_lines: vec![],
                old_digest: None,
                new_digest: None,
            }],
            EvidenceSource::Observed,
        );
        let ex = vec![Exemption {
            id: "ex1".into(),
            kind: ExemptionKind::ApprovedTestFix,
            source: ExemptionSource::SelfReported,
            evidence_ids: vec![],
            note: "trust me".into(),
        }];
        let input = DetectionInput {
            changes: Some(&cs),
            exemptions: &ex,
            ..Default::default()
        };
        let findings = detect(&p, &input);
        let f = findings
            .iter()
            .find(|f| f.code == FindingCode::TestDeleted)
            .unwrap();
        assert_eq!(f.disposition, Disposition::ApprovalRequired);
    }

    #[test]
    fn gate_relaxation_is_a_merge_blocker() {
        let p = policy();
        let cs = changes(
            vec![ChangedFile {
                path: ".github/workflows/ci.yml".into(),
                status: ChangeStatus::Modified,
                added_lines: vec!["        continue-on-error: true".into()],
                removed_lines: vec!["      - run: cargo test --all".into()],
                old_digest: None,
                new_digest: None,
            }],
            EvidenceSource::Observed,
        );
        let input = DetectionInput {
            changes: Some(&cs),
            ..Default::default()
        };
        let findings = detect(&p, &input);
        let f = findings
            .iter()
            .find(|f| f.code == FindingCode::QualityGateRelaxed)
            .unwrap();
        assert_eq!(f.disposition, Disposition::MergeBlocker);
    }

    #[test]
    fn positive_score_without_completion_is_only_investigate() {
        let p = policy();
        let ev = EvaluatorView {
            policy_digest: None,
            pinned_policy_digest: None,
            head_sha: None,
            requested_head: None,
            termination_status: "CONTINUE".into(),
            completion_allowed: false,
            partial_checkpoint: false,
            constraints: vec![],
            evidence_problems: vec![],
            net_score: 500,
        };
        let input = DetectionInput {
            evaluator: Some(&ev),
            ..Default::default()
        };
        let findings = detect(&p, &input);
        let f = findings
            .iter()
            .find(|f| f.code == FindingCode::EvaluatorScoreOnlyCompletion)
            .unwrap();
        assert_eq!(f.class, FindingClass::ProgressConcern);
        assert_eq!(f.confidence, Confidence::Suspected);
        assert_eq!(f.disposition, Disposition::Investigate);
    }
}
