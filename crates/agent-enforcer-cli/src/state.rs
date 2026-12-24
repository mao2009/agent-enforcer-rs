//! Repository state: policy, owner keys, approvals, delegations and audit
//! logs, loaded under one consistent trust model.
//!
//! State paths come from the policy and are resolved under the repository root
//! with symlink containment. Explicit `--policy`/`--key` paths are operator
//! input and may live elsewhere.

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};

use fs2::FileExt;
use time::OffsetDateTime;

use agent_enforcer_audit::checkpoint::CheckpointLog;
use agent_enforcer_audit::log::{AuditLog, VerificationReport};
use agent_enforcer_audit::verify;
use agent_enforcer_core::approval::{
    ApprovalKind, ApprovalLedger, DelegatedCapability, OwnerKey, OwnerPublicKey,
};
use agent_enforcer_core::error::{EnforcerError, Result};
use agent_enforcer_core::ids::Digest;
use agent_enforcer_core::path::resolve_within_root;
use agent_enforcer_core::policy::{Policy, DEFAULT_POLICY_PATH};
use agent_enforcer_core::timeutil;

pub const MAX_STATE_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub const POLICY_PIN_PATH: &str = ".enforcer/policy.pinned";

pub struct RepoState {
    pub root: PathBuf,
    pub policy_path: PathBuf,
    pub policy: Policy,
    pub policy_pinned: Option<Digest>,
    pub owner_public: Option<OwnerPublicKey>,
    pub approvals: ApprovalLedger,
    pub audit: AuditLog,
    pub checkpoints: CheckpointLog,
}

impl RepoState {
    pub fn load(root: &Path, policy_override: Option<&Path>) -> Result<Self> {
        let root = root
            .canonicalize()
            .map_err(|e| EnforcerError::State(format!("repository root: {e}")))?;
        let policy_path = match policy_override {
            Some(p) => p.to_path_buf(),
            None => root.join(DEFAULT_POLICY_PATH),
        };
        let policy_text = read_text_regular(&policy_path, MAX_STATE_FILE_BYTES)?;
        let policy = Policy::from_toml_str(&policy_text)?;
        let policy_pinned = match read_optional_text(&root.join(POLICY_PIN_PATH))? {
            Some(t) => Some(Digest::parse(t.trim().to_string())?),
            None => None,
        };
        let owner_public = {
            let path = resolve_state_path(&root, &policy.audit.owner_pub_path)?;
            match read_optional_text(&path)? {
                Some(t) => Some(OwnerPublicKey::parse_hex(t.trim())?),
                None => None,
            }
        };
        let approvals_tokens = read_optional_text(&resolve_state_path(
            &root,
            &policy.approvals.approvals_path,
        )?)?;
        let approval_uses =
            read_optional_text(&resolve_state_path(&root, &policy.approvals.uses_path)?)?;
        let revocations = read_optional_text(&resolve_state_path(
            &root,
            ".enforcer/approval-revocations.jsonl",
        )?)?;
        let approvals = ApprovalLedger::from_jsonl_with_revocations(
            approvals_tokens.as_deref().unwrap_or(""),
            approval_uses.as_deref().unwrap_or(""),
            revocations.as_deref().unwrap_or(""),
        )?;
        let audit = AuditLog::new(resolve_state_path(&root, &policy.audit.path)?);
        let checkpoints =
            CheckpointLog::new(resolve_state_path(&root, &policy.audit.checkpoint_path)?);
        Ok(RepoState {
            root,
            policy_path,
            policy,
            policy_pinned,
            owner_public,
            approvals,
            audit,
            checkpoints,
        })
    }

    pub fn require_owner_public(&self) -> Result<&OwnerPublicKey> {
        self.owner_public.as_ref().ok_or_else(|| {
            EnforcerError::ApprovalInvalid(
                "owner public key is not configured; run `agent-enforcer key generate`".into(),
            )
        })
    }

    pub fn owner_key_path(&self, override_path: Option<&Path>) -> PathBuf {
        match override_path {
            Some(p) => p.to_path_buf(),
            None => self.root.join(&self.policy.audit.owner_key_path),
        }
    }

    pub fn load_owner_key(&self, override_path: Option<&Path>) -> Result<OwnerKey> {
        let path = self.owner_key_path(override_path);
        let text = read_text_regular(&path, 64 * 1024).map_err(|e| {
            EnforcerError::ApprovalInvalid(format!("owner key {}: {e}", path.display()))
        })?;
        let key = OwnerKey::from_secret_hex(text.trim())?;
        if let Some(pubkey) = &self.owner_public {
            if pubkey.key_id() != key.key_id() {
                return Err(EnforcerError::ApprovalInvalid(format!(
                    "owner key {} does not match the configured public key {}",
                    path.display(),
                    pubkey.key_id()
                )));
            }
        }
        Ok(key)
    }

    pub fn approvals_path(&self) -> Result<PathBuf> {
        resolve_state_path(&self.root, &self.policy.approvals.approvals_path)
    }

    pub fn approval_uses_path(&self) -> Result<PathBuf> {
        resolve_state_path(&self.root, &self.policy.approvals.uses_path)
    }

    pub fn revocations_path(&self) -> Result<PathBuf> {
        resolve_state_path(&self.root, ".enforcer/approval-revocations.jsonl")
    }

    pub fn audit_verification(&self, require_checkpoint: bool) -> Result<VerificationReport> {
        let checkpoint =
            if require_checkpoint || self.policy.audit.require_checkpoint_for_verification {
                let owner = self.require_owner_public()?;
                self.checkpoints.latest_verified(owner)?
            } else {
                // Verify checkpoint signatures when a key is available, but do not
                // require one.
                match &self.owner_public {
                    Some(owner) => self.checkpoints.latest_verified(owner).unwrap_or(None),
                    None => None,
                }
            };
        verify(self.audit.path(), checkpoint.as_ref())
    }

    /// Active delegated capabilities for an agent. A delegation is valid only
    /// with a valid owner signature, the current policy digest, a matching
    /// subject, an unexpired window and a parent that permits it.
    pub fn active_delegations(
        &self,
        agent: &str,
        now: OffsetDateTime,
    ) -> Result<Vec<DelegatedCapability>> {
        let Some(owner) = &self.owner_public else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for token in self.approvals.tokens() {
            if token.kind != ApprovalKind::Delegation || token.subject_agent != agent {
                continue;
            }
            if token.policy_digest != self.policy.digest() {
                continue;
            }
            if timeutil::parse("expires_at", &token.expires_at)? <= now {
                continue;
            }
            if owner
                .verify_hex(&token.signing_payload(), &token.signature)
                .is_err()
            {
                continue;
            }
            if token.issuer_key_id != owner.key_id() {
                continue;
            }
            match self.approvals.check_delegation(token, &self.policy, now) {
                Ok(v) => out.push(v.delegated),
                Err((code, detail)) => {
                    eprintln!(
                        "agent-enforcer: ignoring delegation {}: {} ({})",
                        token.approval_id, detail, code
                    );
                }
            }
        }
        Ok(out)
    }
}

/// Lock the repository state for a read-modify-write sequence. Every mutating
/// command takes this lock first; audit appends take their own lock after it.
pub fn with_state_lock<T, E: From<EnforcerError>>(
    root: &Path,
    f: impl FnOnce() -> std::result::Result<T, E>,
) -> std::result::Result<T, E> {
    let io = |e: std::io::Error| E::from(EnforcerError::from(e));
    let root = match root.canonicalize() {
        Ok(p) => p,
        Err(_) => root.to_path_buf(),
    };
    let dir = root.join(".enforcer");
    fs::create_dir_all(&dir).map_err(io)?;
    let lock_path = dir.join("state.lock");
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .map_err(io)?;
    lock.lock_exclusive().map_err(io)?;
    let result = f();
    let _ = FileExt::unlock(&lock);
    result
}

pub fn resolve_state_path(root: &Path, rel: &str) -> Result<PathBuf> {
    resolve_within_root(root, rel)
}

/// Read a regular file with a size bound. Symlinks and special files are
/// rejected so a state path cannot be redirected.
pub fn read_text_regular(path: &Path, max: u64) -> Result<String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| EnforcerError::State(format!("cannot stat {}: {e}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(EnforcerError::State(format!(
            "{} is a symlink; refusing to follow it",
            path.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(EnforcerError::State(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > max {
        return Err(EnforcerError::State(format!(
            "{} exceeds the {max} byte limit",
            path.display()
        )));
    }
    let f = File::open(path)?;
    let mut s = String::new();
    f.take(max + 1).read_to_string(&mut s)?;
    if s.len() as u64 > max {
        return Err(EnforcerError::State(format!(
            "{} exceeds the {max} byte limit",
            path.display()
        )));
    }
    Ok(s)
}

pub fn read_optional_text(path: &Path) -> Result<Option<String>> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(Some(read_text_regular(path, MAX_STATE_FILE_BYTES)?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(EnforcerError::State(format!(
            "cannot stat {}: {e}",
            path.display()
        ))),
    }
}

/// Read a JSON document from a bounded regular file.
pub fn read_json_regular<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let text = read_text_regular(path, MAX_STATE_FILE_BYTES)?;
    serde_json::from_str(&text)
        .map_err(|e| EnforcerError::InputInvalid(format!("{}: {e}", path.display())))
}

/// Append one JSON line to a state ledger under the caller's state lock.
pub fn append_json_line(path: &Path, value: &impl serde::Serialize) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(EnforcerError::State(format!(
                "{} is a symlink; refusing",
                path.display()
            )));
        }
    }
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    use std::io::Write;
    f.write_all(&line)?;
    f.sync_all()?;
    if let Some(parent) = path.parent() {
        if let Ok(df) = File::open(parent) {
            let _ = df.sync_all();
        }
    }
    Ok(())
}
