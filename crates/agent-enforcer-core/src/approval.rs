//! Owner-signed approvals and capability delegations.
//!
//! An approval is a signed, target-bound, expiring, single-use token. It is
//! issued only by the Owner key and only for an agent other than the issuer.
//! Possession of the token is not enough: it is checked against the exact
//! request digest, the current policy digest, the target HEAD, the expiry
//! window and the append-only consumption ledger.
//!
//! The signature protects the token's content. It does not protect the
//! consumption ledger from an actor who can rewrite it; see the audit crate
//! and the threat model for the residual risk.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::canonical::{canonical_json, sha256_hex};
use crate::error::{EnforcerError, Result};
use crate::ids::{validate_id, CommitSha, Digest};
use crate::operation::{operation_matches, OperationRequest, OperationTarget};
use crate::policy::Policy;
use crate::timeutil;

pub const APPROVAL_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKind {
    Approval,
    Delegation,
}

/// A capability delegated by the Owner from an existing policy grant. A
/// delegation can only narrow the parent: operations, repositories, paths and
/// expiry must all be a subset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegatedCapability {
    pub capability_id: String,
    pub parent_capability: String,
    pub operations: Vec<String>,
    #[serde(default)]
    pub repositories: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub not_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub single_use: bool,
    #[serde(default)]
    pub max_delegations: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalToken {
    pub schema_version: u32,
    pub kind: ApprovalKind,
    pub approval_id: String,
    /// Owner agent identity that signed the token.
    pub issuer_agent: String,
    /// Fingerprint of the Owner public key that signed it.
    pub issuer_key_id: String,
    /// Agent the approval is issued for.
    pub subject_agent: String,
    /// Agent that requested it (may equal subject_agent).
    pub requested_by: String,
    pub operation: String,
    pub target: OperationTarget,
    pub request_digest: Digest,
    pub policy_digest: Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<CommitSha>,
    pub issued_at: String,
    pub expires_at: String,
    pub single_use: bool,
    pub max_uses: u32,
    pub nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_capability: Option<DelegatedCapability>,
    /// Hex-encoded ed25519 signature over the canonical token without this
    /// field.
    pub signature: String,
}

impl ApprovalToken {
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut value = serde_json::to_value(self).expect("approval serializes");
        if let Some(obj) = value.as_object_mut() {
            obj.remove("signature");
        }
        canonical_json(&value)
    }

    pub fn validate_shape(&self) -> Result<()> {
        if self.schema_version != APPROVAL_SCHEMA_VERSION {
            return Err(EnforcerError::ApprovalInvalid(format!(
                "unsupported approval schema_version {}",
                self.schema_version
            )));
        }
        validate_id("approval_id", &self.approval_id)?;
        validate_id("issuer_agent", &self.issuer_agent)?;
        validate_id("issuer_key_id", &self.issuer_key_id)?;
        validate_id("subject_agent", &self.subject_agent)?;
        validate_id("requested_by", &self.requested_by)?;
        validate_id("nonce", &self.nonce)?;
        crate::operation::validate_operation_name(&self.operation)?;
        self.target.validate()?;
        timeutil::parse("issued_at", &self.issued_at)?;
        timeutil::parse("expires_at", &self.expires_at)?;
        if self.max_uses == 0 {
            return Err(EnforcerError::ApprovalInvalid(
                "max_uses must be at least 1".into(),
            ));
        }
        if self.single_use && self.max_uses != 1 {
            return Err(EnforcerError::ApprovalInvalid(
                "single_use requires max_uses = 1".into(),
            ));
        }
        if self.kind == ApprovalKind::Delegation && self.delegated_capability.is_none() {
            return Err(EnforcerError::ApprovalInvalid(
                "delegation token requires delegated_capability".into(),
            ));
        }
        if self.kind == ApprovalKind::Approval && self.delegated_capability.is_some() {
            return Err(EnforcerError::ApprovalInvalid(
                "approval token must not carry delegated_capability".into(),
            ));
        }
        Ok(())
    }
}

/// Owner private key. Never stored in the repository by default; the CLI
/// places it under `.enforcer/keys/` with owner-only permissions, and the
/// threat model states clearly that same-user isolation is not provided.
pub struct OwnerKey {
    signing: SigningKey,
}

impl OwnerKey {
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).expect("OS randomness is available");
        OwnerKey {
            signing: SigningKey::from_bytes(&seed),
        }
    }

    pub fn from_secret_hex(hex_str: &str) -> Result<Self> {
        let bytes = hex::decode(hex_str.trim())
            .map_err(|e| EnforcerError::ApprovalInvalid(format!("invalid owner key hex: {e}")))?;
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| EnforcerError::ApprovalInvalid("owner key must be 32 bytes".into()))?;
        Ok(OwnerKey {
            signing: SigningKey::from_bytes(&arr),
        })
    }

    pub fn secret_hex(&self) -> String {
        hex::encode(self.signing.to_bytes())
    }

    pub fn public_hex(&self) -> String {
        hex::encode(self.signing.verifying_key().to_bytes())
    }

    pub fn key_id(&self) -> String {
        OwnerPublicKey {
            verifying: self.signing.verifying_key(),
        }
        .key_id()
    }

    pub fn public(&self) -> OwnerPublicKey {
        OwnerPublicKey {
            verifying: self.signing.verifying_key(),
        }
    }

    pub fn sign_hex(&self, payload: &[u8]) -> String {
        hex::encode(self.signing.sign(payload).to_bytes())
    }
}

#[derive(Debug, Clone)]
pub struct OwnerPublicKey {
    verifying: VerifyingKey,
}

impl OwnerPublicKey {
    pub fn parse_hex(hex_str: &str) -> Result<Self> {
        let bytes = hex::decode(hex_str.trim())
            .map_err(|e| EnforcerError::ApprovalInvalid(format!("invalid public key hex: {e}")))?;
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| EnforcerError::ApprovalInvalid("public key must be 32 bytes".into()))?;
        let verifying = VerifyingKey::from_bytes(&arr)
            .map_err(|e| EnforcerError::ApprovalInvalid(format!("invalid public key: {e}")))?;
        Ok(OwnerPublicKey { verifying })
    }

    pub fn hex(&self) -> String {
        hex::encode(self.verifying.to_bytes())
    }

    pub fn key_id(&self) -> String {
        format!("ed25519:{}", &sha256_hex(&self.verifying.to_bytes())[..16])
    }

    pub fn verify_hex(&self, payload: &[u8], signature_hex: &str) -> Result<()> {
        let bytes = hex::decode(signature_hex)
            .map_err(|e| EnforcerError::ApprovalInvalid(format!("invalid signature hex: {e}")))?;
        let arr: [u8; 64] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| EnforcerError::ApprovalInvalid("signature must be 64 bytes".into()))?;
        let sig = Signature::from_bytes(&arr);
        self.verifying
            .verify(payload, &sig)
            .map_err(|_| EnforcerError::ApprovalInvalid("signature verification failed".into()))
    }
}

/// One consumption record. Append-only; a use is never deleted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalUse {
    pub schema_version: u32,
    pub approval_id: String,
    pub nonce: String,
    pub used_at: String,
    pub used_by_agent: String,
    pub request_digest: Digest,
    pub policy_digest: Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_event_id: Option<String>,
}

impl ApprovalUse {
    pub fn validate_shape(&self) -> Result<()> {
        if self.schema_version != APPROVAL_SCHEMA_VERSION {
            return Err(EnforcerError::ApprovalInvalid(
                "unsupported approval-use schema_version".into(),
            ));
        }
        validate_id("approval_id", &self.approval_id)?;
        validate_id("nonce", &self.nonce)?;
        validate_id("used_by_agent", &self.used_by_agent)?;
        timeutil::parse("used_at", &self.used_at)?;
        Ok(())
    }
}

/// Owner-signed revocation. Revocation is append-only: an approval is never
/// "un-revoked", a new approval must be issued.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRevocation {
    pub schema_version: u32,
    pub approval_id: String,
    pub revoked_at: String,
    pub revoked_by_agent: String,
    pub issuer_key_id: String,
    pub reason: String,
    pub signature: String,
}

impl ApprovalRevocation {
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut value = serde_json::to_value(self).expect("revocation serializes");
        if let Some(obj) = value.as_object_mut() {
            obj.remove("signature");
        }
        canonical_json(&value)
    }

    pub fn validate_shape(&self) -> Result<()> {
        if self.schema_version != APPROVAL_SCHEMA_VERSION {
            return Err(EnforcerError::ApprovalInvalid(
                "unsupported revocation schema_version".into(),
            ));
        }
        validate_id("approval_id", &self.approval_id)?;
        validate_id("revoked_by_agent", &self.revoked_by_agent)?;
        timeutil::parse("revoked_at", &self.revoked_at)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub struct ApprovalLedger {
    tokens: BTreeMap<String, ApprovalToken>,
    conflicts: BTreeSet<String>,
    uses: Vec<ApprovalUse>,
    invalid_uses: Vec<String>,
    revocations: BTreeMap<String, ApprovalRevocation>,
}

impl ApprovalLedger {
    pub fn from_jsonl(tokens: &str, uses: &str) -> Result<Self> {
        Self::from_jsonl_with_revocations(tokens, uses, "")
    }

    pub fn from_jsonl_with_revocations(
        tokens: &str,
        uses: &str,
        revocations: &str,
    ) -> Result<Self> {
        let mut ledger = ApprovalLedger::default();
        for (line_no, line) in revocations.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let rev: ApprovalRevocation = serde_json::from_str(line).map_err(|e| {
                EnforcerError::ApprovalInvalid(format!(
                    "approval revocations line {}: {e}",
                    line_no + 1
                ))
            })?;
            rev.validate_shape()?;
            match ledger.revocations.get(&rev.approval_id) {
                None => {
                    ledger.revocations.insert(rev.approval_id.clone(), rev);
                }
                Some(existing) if existing == &rev => {}
                Some(_) => {
                    return Err(EnforcerError::ApprovalInvalid(format!(
                        "conflicting revocations for approval {:?}",
                        rev.approval_id
                    )))
                }
            }
        }
        for (line_no, line) in tokens.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let token: ApprovalToken = serde_json::from_str(line).map_err(|e| {
                EnforcerError::ApprovalInvalid(format!("approvals line {}: {e}", line_no + 1))
            })?;
            token.validate_shape()?;
            match ledger.tokens.get(&token.approval_id) {
                None => {
                    ledger.tokens.insert(token.approval_id.clone(), token);
                }
                Some(existing) if existing == &token => {}
                Some(_) => {
                    ledger.conflicts.insert(token.approval_id.clone());
                }
            }
        }
        for (line_no, line) in uses.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let use_rec: ApprovalUse = serde_json::from_str(line).map_err(|e| {
                EnforcerError::ApprovalInvalid(format!("approval uses line {}: {e}", line_no + 1))
            })?;
            if let Err(e) = use_rec.validate_shape() {
                ledger
                    .invalid_uses
                    .push(format!("line {}: {e}", line_no + 1));
                continue;
            }
            ledger.uses.push(use_rec);
        }
        Ok(ledger)
    }

    pub fn token(&self, id: &str) -> Option<&ApprovalToken> {
        self.tokens.get(id)
    }

    pub fn tokens(&self) -> impl Iterator<Item = &ApprovalToken> {
        self.tokens.values()
    }

    pub fn uses(&self) -> &[ApprovalUse] {
        &self.uses
    }

    pub fn uses_for(&self, approval_id: &str) -> usize {
        self.uses
            .iter()
            .filter(|u| u.approval_id == approval_id)
            .count()
    }

    pub fn record_use(&mut self, use_rec: ApprovalUse) {
        self.uses.push(use_rec);
    }

    pub fn has_uses(&self) -> bool {
        !self.uses.is_empty()
    }

    pub fn has_revocations(&self) -> bool {
        !self.revocations.is_empty()
    }

    pub fn replace_uses(&mut self, uses: &str) {
        let mut incoming = Vec::new();
        let mut invalid = Vec::new();
        for (line_no, line) in uses.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let use_rec: ApprovalUse = match serde_json::from_str(line) {
                Ok(u) => u,
                Err(e) => {
                    invalid.push(format!("line {}: {e}", line_no + 1));
                    continue;
                }
            };
            if let Err(e) = use_rec.validate_shape() {
                invalid.push(format!("line {}: {e}", line_no + 1));
                continue;
            }
            incoming.push(use_rec);
        }
        for u in incoming {
            if !self.uses.iter().any(|e| e == &u) {
                self.uses.push(u);
            }
        }
        self.invalid_uses.extend(invalid);
    }

    pub fn replace_revocations(&mut self, revocations: &str) -> Result<()> {
        // Monotonic merge: never remove existing revocations.
        for (line_no, line) in revocations.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let rev: ApprovalRevocation = serde_json::from_str(line).map_err(|e| {
                EnforcerError::ApprovalInvalid(format!(
                    "approval revocations line {}: {e}",
                    line_no + 1
                ))
            })?;
            rev.validate_shape()?;
            match self.revocations.get(&rev.approval_id) {
                None => {
                    self.revocations.insert(rev.approval_id.clone(), rev);
                }
                Some(existing) if existing == &rev => {}
                Some(_) => {
                    return Err(EnforcerError::ApprovalInvalid(format!(
                        "conflicting revocations for approval {:?}",
                        rev.approval_id
                    )))
                }
            }
        }
        Ok(())
    }

    pub fn check(
        &self,
        request: &OperationRequest,
        policy: &Policy,
        owner: &OwnerPublicKey,
        now: OffsetDateTime,
    ) -> ApprovalCheck {
        let Some(id) = request.approval_id.as_deref() else {
            return ApprovalCheck::Missing {
                reason: ApprovalReason::NoApprovalSupplied,
            };
        };
        if self.conflicts.contains(id) {
            return ApprovalCheck::Invalid {
                code: "APPROVAL_CONFLICTING_DEFINITIONS",
                detail: format!("approval {id:?} has conflicting definitions"),
                confidence: Confidence::Confirmed,
            };
        }
        let Some(token) = self.tokens.get(id) else {
            return ApprovalCheck::Invalid {
                code: "APPROVAL_UNKNOWN",
                detail: format!("approval {id:?} is not in the approval store"),
                confidence: Confidence::Confirmed,
            };
        };
        if let Some(rev) = self.revocations.get(id) {
            if let Err(e) = owner.verify_hex(&rev.signing_payload(), &rev.signature) {
                return invalid(
                    "APPROVAL_REVOCATION_SIGNATURE_INVALID",
                    format!("revocation of {id:?} is not validly signed: {e}"),
                    Confidence::Confirmed,
                );
            }
            return invalid(
                "APPROVAL_REVOKED",
                format!(
                    "approval {id:?} was revoked at {} by {}: {}",
                    rev.revoked_at, rev.revoked_by_agent, rev.reason
                ),
                Confidence::Confirmed,
            );
        }

        if let Err(e) = token.validate_shape() {
            return invalid("APPROVAL_MALFORMED", e.to_string(), Confidence::Confirmed);
        }
        if let Err(e) = owner.verify_hex(&token.signing_payload(), &token.signature) {
            return invalid(
                "APPROVAL_SIGNATURE_INVALID",
                format!("approval {id:?}: {e}"),
                Confidence::Confirmed,
            );
        }
        if token.issuer_key_id != owner.key_id() {
            return invalid(
                "APPROVAL_ISSUER_KEY_MISMATCH",
                format!(
                    "approval {id:?} was signed by {} but the trusted owner key is {}",
                    token.issuer_key_id,
                    owner.key_id()
                ),
                Confidence::Confirmed,
            );
        }
        if token.issuer_agent == token.subject_agent {
            return invalid(
                "APPROVAL_SELF_ISSUED",
                format!(
                    "approval {id:?}: agent {:?} cannot approve itself",
                    token.subject_agent
                ),
                Confidence::Confirmed,
            );
        }
        if !policy.is_owner_agent(&token.issuer_agent) {
            return invalid(
                "APPROVAL_ISSUER_NOT_OWNER",
                format!(
                    "approval {id:?}: issuer {:?} is not an owner agent",
                    token.issuer_agent
                ),
                Confidence::Confirmed,
            );
        }
        if token.subject_agent != request.actor.agent_id {
            return invalid(
                "APPROVAL_SUBJECT_MISMATCH",
                format!(
                    "approval {id:?} is for {:?}, request is from {:?}",
                    token.subject_agent, request.actor.agent_id
                ),
                Confidence::Confirmed,
            );
        }
        if token.operation != request.operation {
            return invalid(
                "APPROVAL_OPERATION_MISMATCH",
                format!(
                    "approval {id:?} is for {:?}, request is {:?}",
                    token.operation, request.operation
                ),
                Confidence::Confirmed,
            );
        }
        let req_digest = match request.request_digest() {
            Ok(d) => d,
            Err(e) => return invalid("REQUEST_INVALID", e.to_string(), Confidence::Confirmed),
        };
        if token.request_digest != req_digest {
            return invalid(
                "APPROVAL_REQUEST_MISMATCH",
                format!(
                    "approval {id:?} is bound to request {} but this request is {}",
                    token.request_digest, req_digest
                ),
                Confidence::Confirmed,
            );
        }
        if policy.approvals.bind_policy_digest && token.policy_digest != policy.digest() {
            return invalid(
                "APPROVAL_POLICY_MISMATCH",
                format!(
                    "approval {id:?} was issued under policy {}, current policy is {}",
                    token.policy_digest,
                    policy.digest()
                ),
                Confidence::Confirmed,
            );
        }
        if policy.approvals.require_head_sha {
            match (&token.head_sha, &request.target.head_sha) {
                (Some(a), Some(b)) if a == b => {}
                (None, _) => {
                    return invalid(
                        "APPROVAL_HEAD_MISSING",
                        format!("approval {id:?} is not bound to a HEAD"),
                        Confidence::Confirmed,
                    )
                }
                (Some(a), Some(b)) => {
                    return invalid(
                        "APPROVAL_HEAD_MISMATCH",
                        format!(
                            "approval {id:?} is for HEAD {} but request targets {}",
                            a.as_str(),
                            b.as_str()
                        ),
                        Confidence::Confirmed,
                    )
                }
                (Some(_), None) => {
                    return invalid(
                        "APPROVAL_HEAD_NOT_APPLICABLE",
                        format!("approval {id:?} is HEAD-bound but the request names no HEAD"),
                        Confidence::Confirmed,
                    )
                }
            }
        }
        let issued = match timeutil::parse("issued_at", &token.issued_at) {
            Ok(t) => t,
            Err(e) => {
                return invalid(
                    "APPROVAL_TIME_INVALID",
                    e.to_string(),
                    Confidence::Confirmed,
                )
            }
        };
        let expires = match timeutil::parse("expires_at", &token.expires_at) {
            Ok(t) => t,
            Err(e) => {
                return invalid(
                    "APPROVAL_TIME_INVALID",
                    e.to_string(),
                    Confidence::Confirmed,
                )
            }
        };
        let skew = time::Duration::seconds(policy.approvals.clock_skew_seconds.max(0));
        if issued > now + skew {
            return invalid(
                "APPROVAL_NOT_YET_VALID",
                format!("approval {id:?} is issued in the future"),
                Confidence::Confirmed,
            );
        }
        if expires <= now {
            return invalid(
                "APPROVAL_EXPIRED",
                format!("approval {id:?} expired at {}", token.expires_at),
                Confidence::Confirmed,
            );
        }
        if expires <= issued {
            return invalid(
                "APPROVAL_TTL_INVALID",
                format!("approval {id:?} expires before it is issued"),
                Confidence::Confirmed,
            );
        }
        if expires - issued > time::Duration::seconds(policy.approvals.max_ttl_seconds) {
            return invalid(
                "APPROVAL_TTL_TOO_LONG",
                format!(
                    "approval {id:?} TTL exceeds policy maximum {}s",
                    policy.approvals.max_ttl_seconds
                ),
                Confidence::Confirmed,
            );
        }
        if policy.approvals.require_single_use && !token.single_use {
            return invalid(
                "APPROVAL_NOT_SINGLE_USE",
                format!("policy requires single-use approvals; {id:?} is reusable"),
                Confidence::Confirmed,
            );
        }
        let used = self.uses_for(id);
        if used as u32 >= token.max_uses {
            return invalid(
                "APPROVAL_EXHAUSTED",
                format!(
                    "approval {id:?} has {used} use(s), max_uses is {}",
                    token.max_uses
                ),
                Confidence::Confirmed,
            );
        }
        // A use recorded with a different nonce is a ledger inconsistency.
        for u in self.uses.iter().filter(|u| u.approval_id == id) {
            if u.nonce != token.nonce {
                return invalid(
                    "APPROVAL_USE_NONCE_MISMATCH",
                    format!("approval {id:?} was consumed under a different nonce"),
                    Confidence::Confirmed,
                );
            }
        }
        ApprovalCheck::Valid(Box::new(ValidApproval {
            token: token.clone(),
            uses_so_far: used,
            remaining_uses: token.max_uses - used as u32,
        }))
    }

    /// Validate an approval as a grant for a named operation, without
    /// request-digest binding. Used only for operations whose request is
    /// generated by the enforcer itself (for example `appeal.resolve`) and
    /// documented as grant-style. Signature, issuer, policy digest, expiry,
    /// revocation and exhaustion are still enforced.
    pub fn check_grant(
        &self,
        approval_id: &str,
        operation: &str,
        policy: &Policy,
        owner: &OwnerPublicKey,
        now: OffsetDateTime,
    ) -> ApprovalCheck {
        if self.conflicts.contains(approval_id) {
            return invalid(
                "APPROVAL_CONFLICTING_DEFINITIONS",
                format!("approval {approval_id:?} has conflicting definitions"),
                Confidence::Confirmed,
            );
        }
        let Some(token) = self.tokens.get(approval_id) else {
            return ApprovalCheck::Missing {
                reason: ApprovalReason::NoApprovalSupplied,
            };
        };
        if token.kind != ApprovalKind::Approval {
            return invalid(
                "APPROVAL_IS_DELEGATION",
                format!("{approval_id:?} is a delegation, not an approval"),
                Confidence::Confirmed,
            );
        }
        if let Err(e) = token.validate_shape() {
            return invalid("APPROVAL_MALFORMED", e.to_string(), Confidence::Confirmed);
        }
        if let Err(e) = owner.verify_hex(&token.signing_payload(), &token.signature) {
            return invalid(
                "APPROVAL_SIGNATURE_INVALID",
                format!("approval {approval_id:?}: {e}"),
                Confidence::Confirmed,
            );
        }
        if token.issuer_key_id != owner.key_id() {
            return invalid(
                "APPROVAL_ISSUER_KEY_MISMATCH",
                "approval was signed by a different key".into(),
                Confidence::Confirmed,
            );
        }
        if !policy.is_owner_agent(&token.issuer_agent) {
            return invalid(
                "APPROVAL_ISSUER_NOT_OWNER",
                format!("issuer {:?} is not an owner agent", token.issuer_agent),
                Confidence::Confirmed,
            );
        }
        if token.issuer_agent == token.subject_agent {
            return invalid(
                "APPROVAL_SELF_ISSUED",
                format!("agent {:?} cannot approve itself", token.subject_agent),
                Confidence::Confirmed,
            );
        }
        if !operation_matches(&token.operation, operation) {
            return invalid(
                "APPROVAL_OPERATION_MISMATCH",
                format!(
                    "approval is for {:?}, required {:?}",
                    token.operation, operation
                ),
                Confidence::Confirmed,
            );
        }
        if token.policy_digest != policy.digest() {
            return invalid(
                "APPROVAL_POLICY_MISMATCH",
                "approval was issued under a different policy".into(),
                Confidence::Confirmed,
            );
        }
        if let Some(rev) = self.revocations.get(approval_id) {
            if owner
                .verify_hex(&rev.signing_payload(), &rev.signature)
                .is_err()
            {
                return invalid(
                    "APPROVAL_REVOCATION_SIGNATURE_INVALID",
                    "revocation is not validly signed".into(),
                    Confidence::Confirmed,
                );
            }
            return invalid(
                "APPROVAL_REVOKED",
                format!("approval was revoked: {}", rev.reason),
                Confidence::Confirmed,
            );
        }
        let issued = match timeutil::parse("issued_at", &token.issued_at) {
            Ok(t) => t,
            Err(e) => {
                return invalid(
                    "APPROVAL_TIME_INVALID",
                    e.to_string(),
                    Confidence::Confirmed,
                )
            }
        };
        let expires = match timeutil::parse("expires_at", &token.expires_at) {
            Ok(t) => t,
            Err(e) => {
                return invalid(
                    "APPROVAL_TIME_INVALID",
                    e.to_string(),
                    Confidence::Confirmed,
                )
            }
        };
        if issued > now || expires <= now {
            return invalid(
                "APPROVAL_EXPIRED",
                "approval is not valid at this time".into(),
                Confidence::Confirmed,
            );
        }
        let used = self.uses_for(approval_id);
        if used as u32 >= token.max_uses {
            return invalid(
                "APPROVAL_EXHAUSTED",
                format!("approval has {used} use(s), max {}", token.max_uses),
                Confidence::Confirmed,
            );
        }
        ApprovalCheck::Valid(Box::new(ValidApproval {
            token: token.clone(),
            uses_so_far: used,
            remaining_uses: token.max_uses - used as u32,
        }))
    }

    /// Validate a delegation token against the parent capability. This is a
    /// separate step from the approval check because it needs the policy's
    /// capability set.
    pub fn check_delegation(
        &self,
        token: &ApprovalToken,
        policy: &Policy,
        now: OffsetDateTime,
    ) -> std::result::Result<ValidDelegation, (String, String)> {
        let Some(d) = &token.delegated_capability else {
            return Err((
                "DELEGATION_MISSING_CAPABILITY".into(),
                "delegation token has no delegated capability".into(),
            ));
        };
        let Some(parent) = policy
            .capabilities
            .iter()
            .find(|c| c.id == d.parent_capability)
        else {
            return Err((
                "DELEGATION_PARENT_UNKNOWN".into(),
                format!("parent capability {:?} does not exist", d.parent_capability),
            ));
        };
        if !parent.delegable {
            return Err((
                "DELEGATION_NOT_ALLOWED".into(),
                format!("capability {:?} is not delegable", parent.id),
            ));
        }
        let used = self
            .uses
            .iter()
            .filter(|u| u.approval_id == token.approval_id)
            .count();
        let existing_delegations = policy
            .capabilities
            .iter()
            .filter(|c| c.id.starts_with(&format!("{}/delegated/", parent.id)))
            .count();
        if (existing_delegations + 1) as u32 > parent.max_delegations {
            return Err((
                "DELEGATION_LIMIT_REACHED".into(),
                format!(
                    "capability {:?} allows at most {} delegations",
                    parent.id, parent.max_delegations
                ),
            ));
        }
        if used >= token.max_uses as usize {
            return Err((
                "DELEGATION_EXHAUSTED".into(),
                "delegation token is already consumed".into(),
            ));
        }
        let parent_scope = match parent.scope() {
            Ok(s) => s,
            Err(e) => return Err(("DELEGATION_PARENT_INVALID".into(), e.to_string())),
        };
        let child_scope = match crate::path::ScopeMatcher::build(&d.paths, &d.not_paths) {
            Ok(s) => s,
            Err(e) => return Err(("DELEGATION_SCOPE_INVALID".into(), e.to_string())),
        };
        for op in &d.operations {
            if !parent.matches_operation(op) {
                return Err((
                    "DELEGATION_WIDENS_OPERATIONS".into(),
                    format!("operation {op:?} is outside parent capability"),
                ));
            }
        }
        for r in &d.repositories {
            if !parent.matches_repository(Some(r)) {
                return Err((
                    "DELEGATION_WIDENS_REPOSITORY".into(),
                    format!("repository {r:?} is outside parent capability"),
                ));
            }
        }
        // Every path the child allows must be allowed by the parent. Glob
        // subset checking is undecidable in general; we require the child's
        // globs to be literally among the parent's globs or covered by the
        // parent's forbidden set check at use time. Conservative: the child
        // glob set must be a subset of the parent glob set by construction.
        if !glob_subset(&d.paths, &parent.paths) {
            return Err((
                "DELEGATION_WIDENS_PATHS".into(),
                "delegated path globs are not a subset of the parent's".into(),
            ));
        }
        if let Some(exp) = &d.expires_at {
            let child_exp = match timeutil::parse("delegated.expires_at", exp) {
                Ok(t) => t,
                Err(e) => return Err(("DELEGATION_TIME_INVALID".into(), e.to_string())),
            };
            if let Some(parent_exp) = &parent.expires_at {
                let parent_exp = match timeutil::parse("parent.expires_at", parent_exp) {
                    Ok(t) => t,
                    Err(e) => return Err(("DELEGATION_PARENT_INVALID".into(), e.to_string())),
                };
                if child_exp > parent_exp {
                    return Err((
                        "DELEGATION_WIDENS_EXPIRY".into(),
                        "delegated expiry exceeds the parent's".into(),
                    ));
                }
            }
            if child_exp <= now {
                return Err((
                    "DELEGATION_EXPIRED".into(),
                    "delegated capability is expired".into(),
                ));
            }
        }
        if !parent_scope.allowed_globs().is_empty() && child_scope.allowed_globs().is_empty() {
            return Err((
                "DELEGATION_WIDENS_PATHS".into(),
                "empty child globs would allow every path".into(),
            ));
        }
        Ok(ValidDelegation {
            token: token.clone(),
            delegated: d.clone(),
        })
    }

    pub fn make_use(
        &self,
        token: &ApprovalToken,
        request: &OperationRequest,
        policy: &Policy,
        now: OffsetDateTime,
    ) -> Result<ApprovalUse> {
        Ok(ApprovalUse {
            schema_version: APPROVAL_SCHEMA_VERSION,
            approval_id: token.approval_id.clone(),
            nonce: token.nonce.clone(),
            used_at: timeutil::format(now),
            used_by_agent: request.actor.agent_id.clone(),
            request_digest: request.request_digest()?,
            policy_digest: policy.digest(),
            audit_event_id: None,
        })
    }
}

fn glob_subset(child: &[String], parent: &[String]) -> bool {
    if child.is_empty() {
        return parent.is_empty();
    }
    child.iter().all(|c| parent.iter().any(|p| p == c))
}

fn invalid(code: &'static str, detail: String, confidence: Confidence) -> ApprovalCheck {
    ApprovalCheck::Invalid {
        code,
        detail,
        confidence,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confidence {
    Confirmed,
    Suspected,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalReason {
    NoApprovalSupplied,
}

#[derive(Debug, Clone)]
pub enum ApprovalCheck {
    Valid(Box<ValidApproval>),
    Missing {
        reason: ApprovalReason,
    },
    Invalid {
        code: &'static str,
        detail: String,
        confidence: Confidence,
    },
}

#[derive(Debug, Clone)]
pub struct ValidApproval {
    pub token: ApprovalToken,
    pub uses_so_far: usize,
    pub remaining_uses: u32,
}

#[derive(Debug, Clone)]
pub struct ValidDelegation {
    pub token: ApprovalToken,
    pub delegated: DelegatedCapability,
}

/// Whether a delegated capability covers an operation.
pub fn delegation_matches(
    d: &DelegatedCapability,
    request: &OperationRequest,
) -> std::result::Result<bool, String> {
    if !d
        .operations
        .iter()
        .any(|p| operation_matches(p, &request.operation))
    {
        return Ok(false);
    }
    if !d.repositories.is_empty() {
        match &request.target.repository {
            Some(r) if d.repositories.iter().any(|p| operation_matches(p, r)) => {}
            _ => return Ok(false),
        }
    }
    let scope =
        crate::path::ScopeMatcher::build(&d.paths, &d.not_paths).map_err(|e| e.to_string())?;
    for p in &request.target.paths {
        if !scope.allows(p) {
            return Ok(false);
        }
    }
    Ok(true)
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
id = "deploy"
agent = "worker"
operations = ["git.push"]
delegable = true
max_delegations = 1
"#,
        )
        .unwrap()
    }

    fn request(p: &Policy, approval: Option<&str>) -> OperationRequest {
        let mut r = OperationRequest {
            schema_version: 1,
            operation: "git.push".into(),
            actor: Actor {
                agent_id: "worker".into(),
                session_id: "s1".into(),
                task_id: None,
            },
            target: OperationTarget {
                repository: Some("mao2009/agent-enforcer-rs".into()),
                head_sha: Some(CommitSha::parse("abc1234").unwrap()),
                branch: Some("main".into()),
                ..Default::default()
            },
            requested_at: "2026-01-01T00:00:00Z".into(),
            justification: None,
            approval_id: approval.map(|s| s.to_string()),
            nonce: None,
            metadata: Default::default(),
        };
        r.approval_id = approval.map(|s| s.to_string());
        let _ = p;
        r
    }

    fn issue(
        key: &OwnerKey,
        p: &Policy,
        req: &OperationRequest,
        id: &str,
        max_uses: u32,
    ) -> ApprovalToken {
        let mut t = ApprovalToken {
            schema_version: 1,
            kind: ApprovalKind::Approval,
            approval_id: id.into(),
            issuer_agent: "owner".into(),
            issuer_key_id: key.key_id(),
            subject_agent: req.actor.agent_id.clone(),
            requested_by: req.actor.agent_id.clone(),
            operation: req.operation.clone(),
            target: req.target.clone(),
            request_digest: req.request_digest().unwrap(),
            policy_digest: p.digest(),
            head_sha: req.target.head_sha.clone(),
            issued_at: "2026-01-01T00:00:00Z".into(),
            expires_at: "2026-01-01T01:00:00Z".into(),
            single_use: max_uses == 1,
            max_uses,
            nonce: format!("nonce-{id}"),
            delegated_capability: None,
            signature: String::new(),
        };
        let sig = key.sign_hex(&t.signing_payload());
        t.signature = sig;
        t
    }

    fn now() -> OffsetDateTime {
        timeutil::parse("now", "2026-01-01T00:10:00Z").unwrap()
    }

    #[test]
    fn valid_single_use_approval() {
        let p = policy();
        let key = OwnerKey::generate();
        let req = request(&p, Some("ap1"));
        let ledger = ApprovalLedger {
            tokens: [("ap1".to_string(), issue(&key, &p, &req, "ap1", 1))].into(),
            ..Default::default()
        };
        match ledger.check(&req, &p, &key.public(), now()) {
            ApprovalCheck::Valid(v) => assert_eq!(v.remaining_uses, 1),
            other => panic!("expected valid, got {other:?}"),
        }
    }

    #[test]
    fn reuse_is_rejected_after_consumption() {
        let p = policy();
        let key = OwnerKey::generate();
        let req = request(&p, Some("ap1"));
        let token = issue(&key, &p, &req, "ap1", 1);
        let mut ledger = ApprovalLedger {
            tokens: [("ap1".to_string(), token.clone())].into(),
            ..Default::default()
        };
        ledger.record_use(ledger.make_use(&token, &req, &p, now()).unwrap());
        match ledger.check(&req, &p, &key.public(), now()) {
            ApprovalCheck::Invalid { code, .. } => assert_eq!(code, "APPROVAL_EXHAUSTED"),
            other => panic!("expected exhausted, got {other:?}"),
        }
    }

    #[test]
    fn expired_and_head_mismatch_are_rejected() {
        let p = policy();
        let key = OwnerKey::generate();
        let req = request(&p, Some("ap1"));
        let token = issue(&key, &p, &req, "ap1", 1);
        let ledger = ApprovalLedger {
            tokens: [("ap1".to_string(), token)].into(),
            ..Default::default()
        };
        let later = timeutil::parse("later", "2026-01-02T00:00:00Z").unwrap();
        match ledger.check(&req, &p, &key.public(), later) {
            ApprovalCheck::Invalid { code, .. } => assert_eq!(code, "APPROVAL_EXPIRED"),
            other => panic!("expected expired, got {other:?}"),
        }
        let mut other_req = request(&p, Some("ap1"));
        other_req.target.head_sha = Some(CommitSha::parse("def5678").unwrap());
        match ledger.check(&other_req, &p, &key.public(), now()) {
            ApprovalCheck::Invalid { code, .. } => assert_eq!(code, "APPROVAL_REQUEST_MISMATCH"),
            other => panic!("expected mismatch, got {other:?}"),
        }
    }

    #[test]
    fn forged_signature_is_rejected() {
        let p = policy();
        let key = OwnerKey::generate();
        let other = OwnerKey::generate();
        let req = request(&p, Some("ap1"));
        let mut token = issue(&key, &p, &req, "ap1", 1);
        token.signature = other.sign_hex(&token.signing_payload());
        let ledger = ApprovalLedger {
            tokens: [("ap1".to_string(), token)].into(),
            ..Default::default()
        };
        match ledger.check(&req, &p, &key.public(), now()) {
            ApprovalCheck::Invalid { code, .. } => assert_eq!(code, "APPROVAL_SIGNATURE_INVALID"),
            other => panic!("expected invalid signature, got {other:?}"),
        }
    }

    #[test]
    fn self_issued_approval_is_rejected() {
        let p = policy();
        let key = OwnerKey::generate();
        let req = request(&p, Some("ap1"));
        let mut token = issue(&key, &p, &req, "ap1", 1);
        token.issuer_agent = token.subject_agent.clone();
        token.signature = key.sign_hex(&token.signing_payload());
        let ledger = ApprovalLedger {
            tokens: [("ap1".to_string(), token)].into(),
            ..Default::default()
        };
        match ledger.check(&req, &p, &key.public(), now()) {
            ApprovalCheck::Invalid { code, .. } => assert_eq!(code, "APPROVAL_SELF_ISSUED"),
            other => panic!("expected self-issued, got {other:?}"),
        }
    }
}
