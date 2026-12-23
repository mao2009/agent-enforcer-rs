//! Append-only audit log, hash chain and signed checkpoints for
//! agent-enforcer.
//!
//! What this crate proves: entries are internally consistent, ordered, and
//! anchored to signed checkpoints when one is supplied.
//! What it does not prove: that a log was not truncated before the first
//! checkpoint, or that a checkpoint file next to the log was not rewritten by
//! an actor who also holds the Owner key. Checkpoints must live in a separate
//! trust domain for that guarantee.

pub mod checkpoint;
pub mod entry;
pub mod log;

pub use checkpoint::{Checkpoint, CheckpointLog};
pub use entry::{
    decision_fingerprint, AuditApproval, AuditDecision, AuditDraft, AuditEntry, AuditOperation,
    AuditProvenance, AUDIT_SCHEMA_VERSION, GENESIS_HASH,
};
pub use log::{
    head_fingerprint, read_entries, verify, verify_chain, AuditLog, AuditProblem,
    VerificationReport,
};
