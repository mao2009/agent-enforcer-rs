//! Append-only audit log with file locking and hash chaining.
//!
//! Each append takes an exclusive lock, re-reads the tail under the lock,
//! computes the next entry and fsyncs before releasing. Concurrent writers
//! therefore cannot fork the chain.
//!
//! The hash chain detects modification and reordering of recorded entries. It
//! does NOT prevent an actor with write access from truncating the log or
//! rewriting the whole chain. Signed checkpoints (see `checkpoint`) are the
//! external anchor that detects that; the threat model states the residual
//! risk.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use fs2::FileExt;

use agent_enforcer_core::canonical::sha256_hex;
use agent_enforcer_core::error::{EnforcerError, Result};
use agent_enforcer_core::ids::Digest;
use agent_enforcer_core::timeutil;

use crate::entry::{
    event_id, validate_entry_shape, AuditDraft, AuditEntry, AUDIT_SCHEMA_VERSION, GENESIS_HASH,
};

pub struct AuditLog {
    path: PathBuf,
}

impl AuditLog {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        AuditLog { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn entries(&self) -> Result<Vec<AuditEntry>> {
        read_entries(&self.path)
    }

    /// Append one entry. The returned entry is exactly what was persisted.
    pub fn append(&self, draft: AuditDraft) -> Result<AuditEntry> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let lock_path = lock_path(&self.path);
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)?;
        lock.lock_exclusive()?;
        let result = self.append_locked(draft);
        let _ = FileExt::unlock(&lock);
        result
    }

    fn append_locked(&self, draft: AuditDraft) -> Result<AuditEntry> {
        let entries = read_entries(&self.path)?;
        let (seq, prev_hash) = match entries.last() {
            Some(e) => (e.seq + 1, e.entry_hash.clone()),
            None => (0, GENESIS_HASH.to_string()),
        };
        let mut entry = AuditEntry {
            schema_version: AUDIT_SCHEMA_VERSION,
            seq,
            event_id: String::new(),
            prev_hash,
            entry_hash: String::new(),
            recorded_at: timeutil::now_rfc3339(),
            session_id: draft.session_id,
            agent_id: draft.agent_id,
            actor_kind: draft.actor_kind,
            policy_version: draft.policy_version,
            policy_digest: draft.policy_digest,
            head_sha: draft.head_sha,
            operation: draft.operation,
            decision: draft.decision,
            approval: draft.approval,
            enforcement: draft.enforcement,
            provenance: draft.provenance,
            metadata: draft.metadata,
        };
        entry.event_id = event_id(seq, &entry);
        entry.entry_hash = entry.compute_hash().to_string();
        validate_entry_shape(&entry)?;
        let mut line = serde_json::to_vec(&entry)?;
        line.push(b'\n');
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        file.write_all(&line)?;
        file.sync_all()?;
        Ok(entry)
    }
}

fn lock_path(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".lock");
    PathBuf::from(p)
}

/// Read all entries. Any malformed line is a hard error: a log with a broken
/// tail must never be appended to or trusted.
pub fn read_entries(path: &Path) -> Result<Vec<AuditEntry>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let mut out = Vec::new();
    for (i, line) in reader.lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let entry: AuditEntry = serde_json::from_str(&line).map_err(|e| {
            EnforcerError::AuditInvalid(format!("audit line {} is malformed: {e}", i + 1))
        })?;
        out.push(entry);
    }
    Ok(out)
}

/// Lossy read used by verification so every problem is reported rather than
/// stopping at the first one.
pub fn read_entries_lossy(path: &Path) -> Result<(Vec<AuditEntry>, Vec<AuditProblem>)> {
    if !path.exists() {
        return Ok((Vec::new(), Vec::new()));
    }
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let mut out = Vec::new();
    let mut problems = Vec::new();
    for (i, line) in reader.lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<AuditEntry>(&line) {
            Ok(e) => out.push(e),
            Err(e) => problems.push(AuditProblem {
                seq: None,
                line: i + 1,
                code: "AUDIT_LINE_MALFORMED".into(),
                detail: e.to_string(),
            }),
        }
    }
    Ok((out, problems))
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditProblem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    pub line: usize,
    pub code: String,
    pub detail: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct VerificationReport {
    pub ok: bool,
    pub entries: usize,
    pub last_seq: Option<u64>,
    pub last_hash: String,
    pub problems: Vec<AuditProblem>,
    pub checkpoint_seq: Option<u64>,
    pub truncated_against_checkpoint: bool,
}

impl VerificationReport {
    pub fn digest(&self) -> Digest {
        let value = serde_json::json!({
            "ok": self.ok,
            "entries": self.entries,
            "last_seq": self.last_seq,
            "last_hash": self.last_hash,
            "problems": self.problems,
            "checkpoint_seq": self.checkpoint_seq,
            "truncated_against_checkpoint": self.truncated_against_checkpoint,
        });
        agent_enforcer_core::canonical::canonical_digest(&value)
    }
}

/// Verify the chain structure, hashes, sequence numbers, unique event ids and
/// decision fingerprints.
pub fn verify_chain(entries: &[AuditEntry]) -> Vec<AuditProblem> {
    let mut problems = Vec::new();
    let mut prev = GENESIS_HASH.to_string();
    let mut seen_ids = std::collections::BTreeSet::new();
    let mut expected_seq = 0u64;
    for (i, e) in entries.iter().enumerate() {
        let line = i + 1;
        if e.seq != expected_seq {
            problems.push(AuditProblem {
                seq: Some(e.seq),
                line,
                code: "AUDIT_SEQ_GAP".into(),
                detail: format!("expected seq {expected_seq}, found {}", e.seq),
            });
        }
        expected_seq = e.seq.saturating_add(1);
        if e.prev_hash != prev {
            problems.push(AuditProblem {
                seq: Some(e.seq),
                line,
                code: "AUDIT_PREV_HASH_MISMATCH".into(),
                detail: format!("prev_hash {} does not match previous {}", e.prev_hash, prev),
            });
        }
        if !e.hash_matches() {
            problems.push(AuditProblem {
                seq: Some(e.seq),
                line,
                code: "AUDIT_ENTRY_HASH_MISMATCH".into(),
                detail: "entry content does not match entry_hash".into(),
            });
        }
        if !seen_ids.insert(e.event_id.clone()) {
            problems.push(AuditProblem {
                seq: Some(e.seq),
                line,
                code: "AUDIT_DUPLICATE_EVENT_ID".into(),
                detail: format!("event id {} appears more than once", e.event_id),
            });
        }
        if let Err(err) = validate_entry_shape(e) {
            problems.push(AuditProblem {
                seq: Some(e.seq),
                line,
                code: "AUDIT_ENTRY_INVALID".into(),
                detail: err.to_string(),
            });
        }
        if e.decision.policy_digest != e.policy_digest {
            problems.push(AuditProblem {
                seq: Some(e.seq),
                line,
                code: "AUDIT_POLICY_DIGEST_INCONSISTENT".into(),
                detail: "entry policy digest differs from decision policy digest".into(),
            });
        }
        let expected_fp = crate::entry::decision_fingerprint(
            &e.operation.request_digest,
            &e.decision.policy_digest,
            &e.decision.outcome,
            &e.decision.reason_code,
        );
        if e.decision.decision_fingerprint != expected_fp {
            problems.push(AuditProblem {
                seq: Some(e.seq),
                line,
                code: "AUDIT_DECISION_FINGERPRINT_MISMATCH".into(),
                detail: "stored decision fingerprint does not match its inputs".into(),
            });
        }
        prev = e.entry_hash.clone();
    }
    problems
}

/// Full verification, optionally against a signed checkpoint head.
pub fn verify(
    path: &Path,
    checkpoint: Option<&crate::checkpoint::Checkpoint>,
) -> Result<VerificationReport> {
    let (entries, mut problems) = read_entries_lossy(path)?;
    problems.extend(verify_chain(&entries));
    let last_seq = entries.last().map(|e| e.seq);
    let last_hash = entries
        .last()
        .map(|e| e.entry_hash.clone())
        .unwrap_or_else(|| GENESIS_HASH.to_string());
    let mut truncated = false;
    let mut checkpoint_seq = None;
    if let Some(cp) = checkpoint {
        checkpoint_seq = Some(cp.seq);
        match entries.iter().find(|e| e.seq == cp.seq) {
            None => {
                truncated = true;
                problems.push(AuditProblem {
                    seq: Some(cp.seq),
                    line: 0,
                    code: "AUDIT_TRUNCATED_AGAINST_CHECKPOINT".into(),
                    detail: format!(
                        "checkpoint covers seq {} but the log ends at {:?}",
                        cp.seq, last_seq
                    ),
                });
            }
            Some(e) if e.entry_hash != cp.entry_hash => {
                problems.push(AuditProblem {
                    seq: Some(cp.seq),
                    line: 0,
                    code: "AUDIT_CHECKPOINT_HASH_MISMATCH".into(),
                    detail: format!(
                        "checkpoint entry_hash {} does not match log {}",
                        cp.entry_hash, e.entry_hash
                    ),
                });
            }
            Some(_) => {}
        }
    }
    Ok(VerificationReport {
        ok: problems.is_empty(),
        entries: entries.len(),
        last_seq,
        last_hash,
        problems,
        checkpoint_seq,
        truncated_against_checkpoint: truncated,
    })
}

/// Short digest of the current log head, for pinning in external systems.
pub fn head_fingerprint(path: &Path) -> Result<String> {
    let entries = read_entries(path)?;
    match entries.last() {
        Some(e) => Ok(format!(
            "{}:{}",
            e.seq,
            &sha256_hex(e.entry_hash.as_bytes())[..16]
        )),
        None => Ok(format!("0:{}", &GENESIS_HASH[7..23])),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::{AuditDecision, AuditOperation, AuditProvenance};
    use agent_enforcer_core::decision::EnforcementRecord;
    use agent_enforcer_core::ids::Digest;

    fn tmpdir(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("enforcer-audit-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn draft(op: &str) -> AuditDraft {
        let request_digest = Digest::parse("a".repeat(64)).unwrap();
        let policy_digest = Digest::parse("b".repeat(64)).unwrap();
        AuditDraft {
            session_id: "s".into(),
            agent_id: "a".into(),
            actor_kind: "worker".into(),
            policy_version: "1.0.0".into(),
            policy_digest: policy_digest.clone(),
            head_sha: Some("abc1234".into()),
            operation: AuditOperation {
                code: op.into(),
                target_digest: Digest::parse("c".repeat(64)).unwrap(),
                request_digest: request_digest.clone(),
                repository: None,
                head_sha: None,
            },
            decision: AuditDecision {
                outcome: "ALLOW".into(),
                reason_code: "ALLOW".into(),
                confidence: "CONFIRMED".into(),
                policy_digest: policy_digest.clone(),
                decision_id: "dec:x".into(),
                decision_fingerprint: crate::entry::decision_fingerprint(
                    &request_digest,
                    &policy_digest,
                    "ALLOW",
                    "ALLOW",
                ),
                approval_id: None,
            },
            approval: None,
            enforcement: EnforcementRecord::not_attempted(),
            provenance: AuditProvenance {
                producer: "test".into(),
                producer_version: "0".into(),
                host: None,
                input_digest: None,
            },
            metadata: Default::default(),
        }
    }

    #[test]
    fn appends_chain_and_verifies() {
        let dir = tmpdir("chain");
        let path = dir.join("audit.jsonl");
        let log = AuditLog::new(&path);
        log.append(draft("fs.write")).unwrap();
        log.append(draft("git.push")).unwrap();
        log.append(draft("git.push")).unwrap();
        let report = verify(&path, None).unwrap();
        assert!(report.ok, "{:?}", report.problems);
        assert_eq!(report.entries, 3);
        assert_eq!(report.last_seq, Some(2));
    }

    #[test]
    fn tampering_is_detected() {
        let dir = tmpdir("tamper");
        let path = dir.join("audit.jsonl");
        let log = AuditLog::new(&path);
        log.append(draft("fs.write")).unwrap();
        log.append(draft("git.push")).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        let tampered = text.replacen("\"git.push\"", "\"git.merge\"", 1);
        fs::write(&path, tampered).unwrap();
        let report = verify(&path, None).unwrap();
        assert!(!report.ok);
        assert!(report
            .problems
            .iter()
            .any(|p| p.code == "AUDIT_ENTRY_HASH_MISMATCH"));
    }

    #[test]
    fn truncation_against_checkpoint_is_detected() {
        let dir = tmpdir("trunc");
        let path = dir.join("audit.jsonl");
        let log = AuditLog::new(&path);
        log.append(draft("a")).unwrap();
        let second = log.append(draft("b")).unwrap();
        let cp = crate::checkpoint::Checkpoint::unsigned_for_test(second.seq, &second.entry_hash);
        // Remove the last line.
        let text = fs::read_to_string(&path).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        lines.pop();
        fs::write(&path, lines.join("\n") + "\n").unwrap();
        let report = verify(&path, Some(&cp)).unwrap();
        assert!(!report.ok);
        assert!(report.truncated_against_checkpoint);
    }

    #[test]
    fn concurrent_appends_do_not_fork_the_chain() {
        let dir = tmpdir("concurrent");
        let path = dir.join("audit.jsonl");
        let mut handles = Vec::new();
        for i in 0..8 {
            let p = path.clone();
            handles.push(std::thread::spawn(move || {
                let log = AuditLog::new(p);
                log.append(draft(&format!("op-{i}"))).unwrap();
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let report = verify(&path, None).unwrap();
        assert!(report.ok, "{:?}", report.problems);
        assert_eq!(report.entries, 8);
    }
}
