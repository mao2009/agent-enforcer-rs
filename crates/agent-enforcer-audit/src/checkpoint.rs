//! Signed checkpoints: the external anchor a hash chain cannot provide by
//! itself.
//!
//! A checkpoint commits to a log position and hash. It is signed with the
//! Owner key and should be copied to a trust domain the agent cannot write
//! (another host, a CI artifact, a GitHub release asset, an offline record).
//! Verification against a checkpoint detects truncation and whole-chain
//! rewriting. A checkpoint stored next to the log, signed by a key the agent
//! can read, adds no protection and is explicitly not claimed to.

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use fs2::FileExt;
use serde::{Deserialize, Serialize};

use agent_enforcer_core::approval::{OwnerKey, OwnerPublicKey};
use agent_enforcer_core::canonical::{canonical_json, sha256_hex};
use agent_enforcer_core::error::{EnforcerError, Result};
use agent_enforcer_core::ids::{validate_id, Digest};
use agent_enforcer_core::timeutil;

pub const CHECKPOINT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub schema_version: u32,
    pub checkpoint_id: String,
    pub seq: u64,
    pub entry_hash: String,
    pub policy_digest: Digest,
    pub created_at: String,
    pub signer_key_id: String,
    /// Hex ed25519 signature over the canonical checkpoint without this field.
    pub signature: String,
}

impl Checkpoint {
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut v = serde_json::to_value(self).expect("checkpoint serializes");
        if let Some(o) = v.as_object_mut() {
            o.remove("signature");
        }
        canonical_json(&v)
    }

    pub fn create(
        key: &OwnerKey,
        seq: u64,
        entry_hash: &str,
        policy_digest: &Digest,
    ) -> Result<Self> {
        let mut cp = Checkpoint {
            schema_version: CHECKPOINT_SCHEMA_VERSION,
            checkpoint_id: format!("cp:{seq}:{}", &sha256_hex(entry_hash.as_bytes())[..12]),
            seq,
            entry_hash: entry_hash.to_string(),
            policy_digest: policy_digest.clone(),
            created_at: timeutil::now_rfc3339(),
            signer_key_id: key.key_id(),
            signature: String::new(),
        };
        cp.signature = key.sign_hex(&cp.signing_payload());
        Ok(cp)
    }

    pub fn verify(&self, owner: &OwnerPublicKey) -> Result<()> {
        if self.schema_version != CHECKPOINT_SCHEMA_VERSION {
            return Err(EnforcerError::VerificationFailed(format!(
                "unsupported checkpoint schema_version {}",
                self.schema_version
            )));
        }
        validate_id("checkpoint_id", &self.checkpoint_id)?;
        Digest::parse(self.entry_hash.clone())?;
        if self.signer_key_id != owner.key_id() {
            return Err(EnforcerError::VerificationFailed(format!(
                "checkpoint signed by {} but trusted owner key is {}",
                self.signer_key_id,
                owner.key_id()
            )));
        }
        owner
            .verify_hex(&self.signing_payload(), &self.signature)
            .map_err(|e| EnforcerError::VerificationFailed(format!("checkpoint signature: {e}")))
    }

    #[cfg(test)]
    pub fn unsigned_for_test(seq: u64, entry_hash: &str) -> Self {
        Checkpoint {
            schema_version: CHECKPOINT_SCHEMA_VERSION,
            checkpoint_id: format!("cp:test:{seq}"),
            seq,
            entry_hash: entry_hash.into(),
            policy_digest: Digest::parse("d".repeat(64)).unwrap(),
            created_at: timeutil::now_rfc3339(),
            signer_key_id: "ed25519:test".into(),
            signature: String::new(),
        }
    }
}

pub struct CheckpointLog {
    path: PathBuf,
}

impl CheckpointLog {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        CheckpointLog { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn append(&self, cp: &Checkpoint) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let lock_path = self.path.with_extension("jsonl.lock");
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)?;
        lock.lock_exclusive()?;
        let res = (|| -> Result<()> {
            let existing = self.read_all()?;
            if let Some(last) = existing.last() {
                if cp.seq < last.seq {
                    return Err(EnforcerError::VerificationFailed(
                        "checkpoint seq would go backwards".into(),
                    ));
                }
                if cp.seq == last.seq && cp.entry_hash != last.entry_hash {
                    return Err(EnforcerError::VerificationFailed(
                        "conflicting checkpoint for the same seq".into(),
                    ));
                }
            }
            let mut line = serde_json::to_vec(cp)?;
            line.push(b'\n');
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?;
            f.write_all(&line)?;
            f.sync_all()?;
            Ok(())
        })();
        let _ = FileExt::unlock(&lock);
        res
    }

    pub fn read_all(&self) -> Result<Vec<Checkpoint>> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let f = fs::File::open(&self.path)?;
        let mut out = Vec::new();
        for (i, line) in BufReader::new(f).lines().enumerate() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let cp: Checkpoint = serde_json::from_str(&line).map_err(|e| {
                EnforcerError::VerificationFailed(format!(
                    "checkpoint line {} is malformed: {e}",
                    i + 1
                ))
            })?;
            out.push(cp);
        }
        Ok(out)
    }

    /// Latest checkpoint that verifies against the owner key. Invalid
    /// checkpoints are an error, never silently skipped.
    pub fn latest_verified(&self, owner: &OwnerPublicKey) -> Result<Option<Checkpoint>> {
        let all = self.read_all()?;
        let mut prev_seq: Option<u64> = None;
        for cp in &all {
            cp.verify(owner)?;
            if let Some(p) = prev_seq {
                if cp.seq < p {
                    return Err(EnforcerError::VerificationFailed(
                        "checkpoint sequence goes backwards".into(),
                    ));
                }
            }
            prev_seq = Some(cp.seq);
        }
        Ok(all.into_iter().last())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("enforcer-cp-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn signed_checkpoint_round_trip_and_tamper() {
        let key = OwnerKey::generate();
        let d = Digest::parse("a".repeat(64)).unwrap();
        let cp = Checkpoint::create(&key, 5, &format!("sha256:{}", "b".repeat(64)), &d).unwrap();
        cp.verify(&key.public()).unwrap();
        let mut bad = cp.clone();
        bad.seq = 6;
        assert!(bad.verify(&key.public()).is_err());
    }

    #[test]
    fn log_appends_and_finds_latest() {
        let dir = tmpdir("log");
        let path = dir.join("checkpoints.jsonl");
        let log = CheckpointLog::new(&path);
        let key = OwnerKey::generate();
        let d = Digest::parse("a".repeat(64)).unwrap();
        for seq in 0..3u64 {
            let cp =
                Checkpoint::create(&key, seq, &format!("sha256:{}", "b".repeat(64)), &d).unwrap();
            log.append(&cp).unwrap();
        }
        let latest = log.latest_verified(&key.public()).unwrap().unwrap();
        assert_eq!(latest.seq, 2);
    }

    #[test]
    fn malformed_checkpoint_line_is_an_error() {
        let dir = tmpdir("bad");
        let path = dir.join("checkpoints.jsonl");
        let mut f = fs::File::create(&path).unwrap();
        writeln!(f, "{{not json}}").unwrap();
        let log = CheckpointLog::new(&path);
        assert!(log.read_all().is_err());
    }
}
