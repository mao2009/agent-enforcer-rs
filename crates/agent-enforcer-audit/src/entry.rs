//! Audit entries: the append-only record of operations, decisions,
//! approvals and enforcement outcomes.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use agent_enforcer_core::approval::ApprovalToken;
use agent_enforcer_core::canonical::{canonical_digest, canonical_json};
use agent_enforcer_core::decision::{Decision, EnforcementRecord};
use agent_enforcer_core::error::Result;
use agent_enforcer_core::ids::{validate_id, Digest};
use agent_enforcer_core::timeutil;

pub const AUDIT_SCHEMA_VERSION: u32 = 1;
pub const GENESIS_HASH: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditOperation {
    pub code: String,
    pub target_digest: Digest,
    pub request_digest: Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditDecision {
    pub outcome: String,
    pub reason_code: String,
    pub confidence: String,
    pub policy_digest: Digest,
    pub decision_id: String,
    /// Deterministic digest of (operation request digest, policy digest,
    /// outcome, reason code). Replay recomputes it.
    pub decision_fingerprint: Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditApproval {
    pub approval_id: String,
    pub issuer_agent: String,
    pub issuer_key_id: String,
    pub subject_agent: String,
    pub nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditProvenance {
    pub producer: String,
    pub producer_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_digest: Option<Digest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    pub schema_version: u32,
    pub seq: u64,
    pub event_id: String,
    pub prev_hash: String,
    pub entry_hash: String,
    pub recorded_at: String,
    pub session_id: String,
    pub agent_id: String,
    pub actor_kind: String,
    pub policy_version: String,
    pub policy_digest: Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    pub operation: AuditOperation,
    pub decision: AuditDecision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<AuditApproval>,
    pub enforcement: EnforcementRecord,
    pub provenance: AuditProvenance,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

impl AuditEntry {
    /// Hash of the entry with `entry_hash` excluded. Object keys are sorted by
    /// the canonical serializer, so field declaration order does not matter.
    pub fn compute_hash(&self) -> Digest {
        let mut value = serde_json::to_value(self).expect("audit entry serializes");
        if let Some(obj) = value.as_object_mut() {
            obj.remove("entry_hash");
        }
        canonical_digest(&value)
    }

    pub fn hash_matches(&self) -> bool {
        self.entry_hash == self.compute_hash().to_string()
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        canonical_json(&serde_json::to_value(self).expect("audit entry serializes"))
    }
}

/// Everything needed to append an entry; seq, prev_hash, entry_hash and
/// event_id are assigned by the log.
#[derive(Debug, Clone)]
pub struct AuditDraft {
    pub session_id: String,
    pub agent_id: String,
    pub actor_kind: String,
    pub policy_version: String,
    pub policy_digest: Digest,
    pub head_sha: Option<String>,
    pub operation: AuditOperation,
    pub decision: AuditDecision,
    pub approval: Option<AuditApproval>,
    pub enforcement: EnforcementRecord,
    pub provenance: AuditProvenance,
    pub metadata: BTreeMap<String, String>,
}

impl AuditDraft {
    pub fn from_decision(
        decision: &Decision,
        actor_kind: &str,
        approval: Option<&ApprovalToken>,
        producer: &str,
        producer_version: &str,
    ) -> Result<Self> {
        let request_digest = decision.operation.request_digest()?;
        let target_digest = decision.operation.target.digest()?;
        let fingerprint = decision_fingerprint(
            &request_digest,
            &decision.policy_digest,
            decision.outcome.as_str(),
            &decision.reason_code,
        );
        Ok(AuditDraft {
            session_id: decision.operation.actor.session_id.clone(),
            agent_id: decision.operation.actor.agent_id.clone(),
            actor_kind: actor_kind.into(),
            policy_version: decision.policy_version.clone(),
            policy_digest: decision.policy_digest.clone(),
            head_sha: decision
                .operation
                .target
                .head_sha
                .as_ref()
                .map(|h| h.as_str().to_string()),
            operation: AuditOperation {
                code: decision.operation.operation.clone(),
                target_digest,
                request_digest: request_digest.clone(),
                repository: decision.operation.target.repository.clone(),
                head_sha: decision
                    .operation
                    .target
                    .head_sha
                    .as_ref()
                    .map(|h| h.as_str().to_string()),
            },
            decision: AuditDecision {
                outcome: decision.outcome.as_str().into(),
                reason_code: decision.reason_code.clone(),
                confidence: format!("{:?}", decision.confidence).to_uppercase(),
                policy_digest: decision.policy_digest.clone(),
                decision_id: decision.decision_id.clone(),
                decision_fingerprint: fingerprint,
                approval_id: decision.operation.approval_id.clone(),
            },
            approval: approval.map(|a| AuditApproval {
                approval_id: a.approval_id.clone(),
                issuer_agent: a.issuer_agent.clone(),
                issuer_key_id: a.issuer_key_id.clone(),
                subject_agent: a.subject_agent.clone(),
                nonce: a.nonce.clone(),
                consumed_at: None,
            }),
            enforcement: decision.enforcement.clone(),
            provenance: AuditProvenance {
                producer: producer.into(),
                producer_version: producer_version.into(),
                host: None,
                input_digest: Some(request_digest),
            },
            metadata: BTreeMap::new(),
        })
    }
}

pub fn decision_fingerprint(
    request_digest: &Digest,
    policy_digest: &Digest,
    outcome: &str,
    reason_code: &str,
) -> Digest {
    canonical_digest(&serde_json::json!({
        "request_digest": request_digest,
        "policy_digest": policy_digest,
        "outcome": outcome,
        "reason_code": reason_code,
    }))
}

/// Generate an event id from the entry content and position. Unique because
/// seq is unique; deterministic for replay.
pub fn event_id(seq: u64, entry: &AuditEntry) -> String {
    let mut copy = entry.clone();
    copy.event_id = String::new();
    copy.entry_hash = String::new();
    let d = canonical_digest(&serde_json::to_value(&copy).expect("entry serializes"));
    format!(
        "evt:{seq}:{}",
        &d.as_str().trim_start_matches("sha256:")[..16]
    )
}

pub fn validate_entry_shape(e: &AuditEntry) -> Result<()> {
    if e.schema_version != AUDIT_SCHEMA_VERSION {
        return Err(agent_enforcer_core::error::EnforcerError::AuditInvalid(
            format!("unsupported audit schema_version {}", e.schema_version),
        ));
    }
    validate_id("event_id", &e.event_id)?;
    validate_id("session_id", &e.session_id)?;
    validate_id("agent_id", &e.agent_id)?;
    validate_id("actor_kind", &e.actor_kind)?;
    timeutil::parse("recorded_at", &e.recorded_at)?;
    Digest::parse(e.prev_hash.clone())?;
    Digest::parse(e.entry_hash.clone())?;
    Ok(())
}
