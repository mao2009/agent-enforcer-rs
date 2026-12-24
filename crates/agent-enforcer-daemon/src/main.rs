//! Independent enforcement daemon.
//!
//! The daemon owns the policy, the approval ledger and the audit log. Clients
//! connect over a Unix domain socket and are identified by OS peer credentials
//! (UID/GID/PID), never by self-reported IDs. The daemon never executes
//! arbitrary commands; it only evaluates typed operation requests and returns
//! decisions.
//!
//! R4 hardening:
//! - Strict default-deny on every input (unknown operation, unknown schema,
//!   missing fields, capability mismatch, approval mismatch, policy failure).
//! - Trusted agent identity is derived from the peer UID via an Owner-managed
//!   identity map; a self-reported `agent_id` that does not match is denied.
//! - Approval ledger (existing core engine) is integrated: signature, expiry,
//!   single-use consumption, target binding.
//! - Audit persistence via agent-enforcer-audit.
//! - Bounded concurrency, timeouts, request size limits.
//! - Safe state loading with ownership/permission/symlink checks.
//! - Exclusive lock to prevent duplicate instances.

use fs2::FileExt;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use agent_enforcer_daemon::executor::{TrustedExecutor, TrustedOperation};

use agent_enforcer_daemon::identity::IdentityMap;

use agent_enforcer_audit::log::AuditLog;
use agent_enforcer_core::approval::{ApprovalLedger, OwnerPublicKey};
use agent_enforcer_core::error::{EnforcerError, Result};
use agent_enforcer_core::ids::CommitSha;
use agent_enforcer_core::operation::{Actor, OperationRequest, OperationTarget};
use agent_enforcer_core::policy::Policy;
use agent_enforcer_core::timeutil;
use serde::Deserialize;
use serde_json::{json, Value};

pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
pub const MAX_CONCURRENT: usize = 64;
pub const READ_TIMEOUT: Duration = Duration::from_secs(10);
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub schema_version: u32,
    pub agent_id: String,
    pub operation: String,
    #[serde(default)]
    pub target_repository: Option<String>,
    #[serde(default)]
    pub target_paths: Vec<String>,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub target_head_sha: Option<String>,
    #[serde(default)]
    pub approval_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedIdentity {
    pub uid: u32,
    pub agent_id: String,
    pub is_owner: bool,
}

pub struct Daemon {
    pub policy: Policy,
    pub owner_public: Option<OwnerPublicKey>,
    pub approvals: Arc<Mutex<ApprovalLedger>>,
    pub audit: AuditLog,
    pub lock_file: Option<fs::File>,
    pub socket_path: PathBuf,
    pub state_dir: PathBuf,
    pub identity_map: IdentityMap,
    pub active: Arc<AtomicUsize>,
}

impl Daemon {
    pub fn load(state_dir: &Path) -> Result<Self> {
        validate_state_dir(state_dir)?;
        // Acquire exclusive lock before reading any state.
        let lock_path = state_dir.join("daemon.lock");
        let lock_file = fs::File::create(&lock_path)?;
        lock_file
            .try_lock_exclusive()
            .map_err(|_| EnforcerError::State("another daemon instance is running".into()))?;
        let policy_path = state_dir.join("policy.toml");
        let text = safe_read_file(&policy_path)?;
        let policy = Policy::from_toml_str(&text)?;
        let owner_public = match safe_read_file(&state_dir.join("owner.pub")) {
            Ok(t) => Some(OwnerPublicKey::parse_hex(t.trim())?),
            Err(_) => None,
        };
        fn read_optional(path: &Path) -> Result<String> {
            if !path.exists() {
                return Ok(String::new());
            }
            safe_read_file(path)
        }
        let approvals_tokens = read_optional(&state_dir.join("approvals.jsonl"))?;
        let approval_uses = read_optional(&state_dir.join("approval-uses.jsonl"))?;
        let approval_revocations = read_optional(&state_dir.join("approval-revocations.jsonl"))?;
        let approvals = Arc::new(Mutex::new(ApprovalLedger::from_jsonl_with_revocations(
            &approvals_tokens,
            &approval_uses,
            &approval_revocations,
        )?));
        let audit_path = state_dir.join("audit.jsonl");
        let audit = AuditLog::new(audit_path);
        // Owner-managed identity map: uid -> agent_id
        let mut identity_map = IdentityMap::new();
        if let Ok(text) = safe_read_file(&state_dir.join("identities.toml")) {
            identity_map = IdentityMap::from_toml(&text).map_err(EnforcerError::State)?;
        }
        // Default: root (uid 0) maps to "owner" if declared in policy
        if !identity_map.contains(&0) && policy.is_owner_agent("owner") {
            identity_map.insert(0, "owner".to_string());
        }
        Ok(Daemon {
            policy,
            owner_public,
            approvals,
            audit,
            lock_file: Some(lock_file),
            socket_path: state_dir.join("enforcer.sock"),
            state_dir: state_dir.to_path_buf(),
            identity_map,
            active: Arc::new(AtomicUsize::new(0)),
        })
    }

    pub fn run(&self) -> Result<()> {
        if self.socket_path.exists() {
            // Only remove if stale (no live listener)
            if std::os::unix::net::UnixStream::connect(&self.socket_path).is_err() {
                fs::remove_file(&self.socket_path)?;
            } else {
                return Err(EnforcerError::State(
                    "socket already in use by another process".into(),
                ));
            }
        }
        let listener = UnixListener::bind(&self.socket_path)?;
        fs::set_permissions(&self.socket_path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(false)?;
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    if self.active.load(Ordering::SeqCst) >= MAX_CONCURRENT {
                        let _ = stream.shutdown(Shutdown::Both);
                        continue;
                    }
                    self.active.fetch_add(1, Ordering::SeqCst);
                    let active = self.active.clone();
                    let policy = self.policy.clone();
                    let owner_public = self.owner_public.clone();
                    let approvals = self.approvals.clone();
                    let audit_path = self.audit.path().to_path_buf();
                    let state_dir = self.state_dir.clone();
                    let identity_map = self.identity_map.clone();
                    std::thread::spawn(move || {
                        handle_stream(
                            stream,
                            policy,
                            owner_public,
                            approvals,
                            audit_path,
                            state_dir,
                            identity_map,
                        );
                        active.fetch_sub(1, Ordering::SeqCst);
                    });
                }
                Err(e) => {
                    eprintln!("daemon: accept error: {e}");
                }
            }
        }
        Ok(())
    }
}

fn validate_state_dir(dir: &Path) -> Result<()> {
    let meta =
        fs::symlink_metadata(dir).map_err(|e| EnforcerError::State(format!("state dir: {e}")))?;
    if meta.file_type().is_symlink() {
        return Err(EnforcerError::State(
            "state dir must not be a symlink".into(),
        ));
    }
    if !meta.is_dir() {
        return Err(EnforcerError::State("state dir must be a directory".into()));
    }
    // Check permissions: must not be writable by group/other
    let mode = meta.permissions().mode();
    if mode & 0o022 != 0 {
        return Err(EnforcerError::State(format!(
            "state dir permissions too open: {:o}",
            mode & 0o777
        )));
    }
    Ok(())
}

fn safe_read_file(path: &Path) -> Result<String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| EnforcerError::State(format!("{}: {e}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(EnforcerError::State(format!(
            "{} is a symlink; refusing",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(EnforcerError::State(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > 64 * 1024 * 1024 {
        return Err(EnforcerError::State(format!(
            "{} too large",
            path.display()
        )));
    }
    fs::read_to_string(path).map_err(|e| EnforcerError::State(format!("{}: {e}", path.display())))
}

fn make_operation_request(
    req: &Request,
    agent_id: &str,
) -> std::result::Result<OperationRequest, String> {
    let head = match &req.target_head_sha {
        None => None,
        Some(h) => {
            Some(CommitSha::parse(h.clone()).map_err(|e| format!("invalid target_head_sha: {e}"))?)
        }
    };
    Ok(OperationRequest {
        schema_version: 1,
        operation: req.operation.clone(),
        actor: Actor {
            agent_id: agent_id.to_string(),
            session_id: req.session_id.clone().unwrap_or_else(|| "daemon".into()),
            task_id: None,
        },
        target: OperationTarget {
            repository: req.target_repository.clone(),
            paths: req.target_paths.clone(),
            head_sha: head,
            ..Default::default()
        },
        requested_at: timeutil::now_rfc3339(),
        justification: None,
        approval_id: req.approval_id.clone(),
        nonce: None,
        metadata: Default::default(),
    })
}

#[derive(Debug, Clone, Copy)]
pub struct PeerInfo {
    pub uid: u32,
    pub gid: u32,
    pub pid: i32,
}

#[cfg(target_os = "linux")]
fn get_peer_credentials(stream: &std::os::unix::net::UnixStream) -> Result<PeerInfo> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(EnforcerError::State("cannot read peer credentials".into()));
    }
    Ok(PeerInfo {
        uid: cred.uid,
        gid: cred.gid,
        pid: cred.pid,
    })
}

#[cfg(not(target_os = "linux"))]
fn get_peer_credentials(_stream: &std::os::unix::net::UnixStream) -> Result<PeerInfo> {
    Err(EnforcerError::State(
        "peer credentials only on Linux".into(),
    ))
}

fn handle_stream(
    mut stream: std::os::unix::net::UnixStream,
    policy: Policy,
    owner_public: Option<OwnerPublicKey>,
    approvals: Arc<Mutex<ApprovalLedger>>,
    audit_path: PathBuf,
    state_dir: PathBuf,
    identity_map: IdentityMap,
) {
    let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
    let peer = match get_peer_credentials(&stream) {
        Ok(p) => p,
        Err(_) => {
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }
    };
    let trusted_agent = match identity_map.get(&peer.uid) {
        Some(a) => a.clone(),
        None => {
            let _ = writeln!(
                stream,
                "{}",
                json!({"ok": false, "decision": "DENY", "reason": "DENY_UNKNOWN_UID", "peer_uid": peer.uid})
            );
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }
    };
    let audit = AuditLog::new(audit_path);
    let reader = BufReader::new(stream.try_clone().unwrap());
    for line in reader.lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.len() > MAX_REQUEST_BYTES {
            let _ = writeln!(
                stream,
                "{}",
                json!({"ok": false, "error": "request too large"})
            );
            let _ = stream.flush();
            break;
        }
        if line.trim().is_empty() {
            continue;
        }
        let resp = dispatch_request(
            &line,
            &peer,
            &trusted_agent,
            &policy,
            &owner_public,
            approvals.clone(),
            &audit,
            &state_dir,
        );
        if writeln!(stream, "{}", serde_json::to_string(&resp).unwrap()).is_err() {
            break;
        }
        let _ = stream.flush();
    }
    let _ = stream.shutdown(Shutdown::Both);
}

#[allow(clippy::too_many_arguments)]
fn dispatch_request(
    line: &str,
    peer: &PeerInfo,
    trusted_agent: &str,
    policy: &Policy,
    owner_public: &Option<OwnerPublicKey>,
    approvals: Arc<Mutex<ApprovalLedger>>,
    _audit: &AuditLog,
    _state_dir: &Path,
) -> Value {
    let req: Request = match serde_json::from_str(line.trim()) {
        Ok(r) => r,
        Err(e) => return json!({"ok": false, "error": format!("invalid request: {e}")}),
    };
    if req.schema_version != 1 {
        return json!({"ok": false, "decision": "DENY", "reason": "DENY_UNSUPPORTED_SCHEMA"});
    }
    if req.agent_id != trusted_agent {
        return json!({"ok": false, "decision": "DENY", "reason": "DENY_IDENTITY_MISMATCH", "trusted": trusted_agent, "claimed": req.agent_id});
    }
    let operation = &req.operation;
    let known_ops = [
        "git.push",
        "git.force_push",
        "git.merge",
        "git.tag",
        "git.reset_hard",
        "gh.pr.merge",
        "gh.release",
        "release.publish",
        "policy.modify",
        "capability.grant",
        "approval.issue",
        "audit.modify",
        "audit.checkpoint",
        "test.delete",
        "test.disable",
        "quality_gate.modify",
        "completion_criteria.modify",
        "evaluator.policy.modify",
        "fs.write",
        "fs.delete",
        "exec",
        "exec.unknown",
    ];
    if !known_ops.contains(&operation.as_str()) {
        return json!({"ok": false, "decision": "DENY", "reason": "DENY_UNKNOWN_OPERATION"});
    }
    if policy.is_forbidden(operation) {
        return json!({"ok": true, "decision": "DENY", "reason": "DENY_FORBIDDEN_OPERATION"});
    }
    if policy.is_owner_only(operation) && !policy.is_owner_agent(trusted_agent) {
        return json!({"ok": true, "decision": "DENY", "reason": "DENY_NOT_OWNER"});
    }
    let caps = policy.matching_capabilities(trusted_agent, operation);
    let is_owner = policy.is_owner_agent(trusted_agent);
    // Default-deny: an operation is allowed only when a capability covers it,
    // or it is an owner-only operation performed by an owner agent.
    if caps.is_empty() && !(is_owner && policy.is_owner_only(operation)) {
        return json!({"ok": true, "decision": "DENY", "reason": "DENY_NO_CAPABILITY"});
    }
    // Approval check for approval-required operations
    if policy.requires_approval(operation) {
        match &req.approval_id {
            Some(_id) => {
                if let Some(owner) = owner_public {
                    let dummy_req = match make_operation_request(&req, trusted_agent) {
                        Ok(r) => r,
                        Err(e) => {
                            return json!({"ok": true, "decision": "DENY", "reason": "DENY_INVALID_TARGET", "detail": e.to_string()});
                        }
                    };
                    let mut ledger = match approvals.lock() {
                        Ok(g) => g,
                        Err(_) => {
                            return json!({"ok": true, "decision": "DENY", "reason": "DENY_MUTEX_POISONED"});
                        }
                    };
                    let uses_path = _state_dir.join("approval-uses.jsonl");
                    let revs_path = _state_dir.join("approval-revocations.jsonl");
                    if let Ok(text) = safe_read_file(&uses_path) {
                        ledger.replace_uses(&text);
                    } else if uses_path.exists() {
                        return json!({"ok": true, "decision": "DENY", "reason": "DENY_APPROVAL_STATE_READ_FAILED"});
                    }
                    if let Ok(text) = safe_read_file(&revs_path) {
                        if let Err(e) = ledger.replace_revocations(&text) {
                            return json!({"ok": true, "decision": "DENY", "reason": "DENY_APPROVAL_STATE_READ_FAILED", "detail": e.to_string()});
                        }
                    } else if revs_path.exists() {
                        return json!({"ok": true, "decision": "DENY", "reason": "DENY_APPROVAL_STATE_READ_FAILED"});
                    }
                    match ledger.check(&dummy_req, policy, owner, timeutil::now()) {
                        agent_enforcer_core::approval::ApprovalCheck::Valid(v) => {
                            // Consume single-use approval atomically.
                            // Failure to consume or persist means DENY.
                            match ledger.make_use(&v.token, &dummy_req, policy, timeutil::now()) {
                                Ok(u) => {
                                    let persist_ok =
                                        (|| -> std::result::Result<(), std::io::Error> {
                                            use std::io::Write;
                                            if let Some(parent) = uses_path.parent() {
                                                std::fs::create_dir_all(parent)?;
                                            }
                                            let mut line = serde_json::to_vec(&u)
                                                .map_err(std::io::Error::other)?;
                                            line.push(b'\n');
                                            let mut f = std::fs::OpenOptions::new()
                                                .create(true)
                                                .append(true)
                                                .open(&uses_path)?;
                                            f.write_all(&line)?;
                                            f.sync_all()?;
                                            if let Some(parent) = uses_path.parent() {
                                                if let Ok(df) = std::fs::File::open(parent) {
                                                    let _ = df.sync_all();
                                                }
                                            }
                                            Ok(())
                                        })();
                                    if persist_ok.is_err() {
                                        return json!({"ok": true, "decision": "DENY", "reason": "DENY_APPROVAL_PERSIST_FAILED"});
                                    }
                                    ledger.record_use(u);
                                }
                                Err(_) => {
                                    return json!({"ok": true, "decision": "DENY", "reason": "DENY_APPROVAL_CONSUME_FAILED"});
                                }
                            }
                        }
                        _ => {
                            return json!({"ok": true, "decision": "DENY", "reason": "DENY_APPROVAL_INVALID"});
                        }
                    }
                } else {
                    return json!({"ok": true, "decision": "DENY", "reason": "DENY_NO_OWNER_KEY"});
                }
            }
            None => {
                return json!({"ok": true, "decision": "DENY", "reason": "DENY_APPROVAL_REQUIRED"});
            }
        }
    }
    // Audit persistence: failure on protected ops means DENY.
    let audit_ok = (|| -> std::result::Result<(), std::io::Error> {
        use std::io::Write;
        let audit_path = _audit.path();
        if let Some(parent) = audit_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let entry = json!({
            "event_id": format!("daemon:{}", agent_enforcer_core::canonical::sha256_hex(format!("{}:{}", trusted_agent, timeutil::now_rfc3339()).as_bytes())),
            "agent": trusted_agent,
            "peer_uid": peer.uid,
            "peer_pid": peer.pid,
            "operation": operation,
            "decision": "ALLOW",
            "policy_digest": policy.digest().to_string(),
            "timestamp": timeutil::now_rfc3339(),
        });
        let mut line = serde_json::to_vec(&entry).map_err(std::io::Error::other)?;
        line.push(b'\n');
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(audit_path)?;
        f.write_all(&line)?;
        f.sync_all()?;
        Ok(())
    })();
    if audit_ok.is_err() && policy.is_protected(operation) {
        return json!({"ok": true, "decision": "DENY", "reason": "DENY_AUDIT_PERSIST_FAILED"});
    }
    // Trusted typed executor: actually perform supported protected mutations.
    // Unsupported protected operations remain authorization-only and are not
    // silently executed.
    let exec_result = match operation.as_str() {
        "fs.write" => {
            let content = match &req.content {
                Some(c) => c.as_bytes().to_vec(),
                None => {
                    return json!({"ok": true, "decision": "DENY", "reason": "DENY_MISSING_CONTENT"});
                }
            };
            let target_rel = req.target_paths.first().cloned().unwrap_or_default();
            if target_rel.is_empty() {
                return json!({"ok": true, "decision": "DENY", "reason": "DENY_MISSING_TARGET"});
            }
            let ex = TrustedExecutor::new(_state_dir.to_path_buf());
            Some(ex.execute(&TrustedOperation::FsWrite {
                relative_path: target_rel,
                content,
            }))
        }
        "fs.delete" => {
            let target_rel = req.target_paths.first().cloned().unwrap_or_default();
            if target_rel.is_empty() {
                return json!({"ok": true, "decision": "DENY", "reason": "DENY_MISSING_TARGET"});
            }
            let ex = TrustedExecutor::new(_state_dir.to_path_buf());
            Some(ex.execute(&TrustedOperation::FsDelete {
                relative_path: target_rel,
            }))
        }
        _ => None,
    };
    let mut resp = json!({
        "ok": true,
        "decision": "ALLOW",
        "reason": "ALLOW_CAPABILITY",
        "policy_version": policy.policy_version(),
        "policy_digest": policy.digest().to_string(),
        "peer_uid": peer.uid,
        "peer_pid": peer.pid,
        "trusted_agent": trusted_agent,
    });
    if let Some(r) = exec_result {
        resp["execution"] = serde_json::to_value(r).unwrap();
    }
    resp
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let state_dir = args
        .iter()
        .skip_while(|a| *a != "--state-dir")
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/agent-enforcer"));
    let daemon = match Daemon::load(&state_dir) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("daemon: failed to load state: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = daemon.run() {
        eprintln!("daemon: {e}");
        std::process::exit(1);
    }
}
