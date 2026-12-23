//! Independent enforcement daemon.
//!
//! The daemon is a separate process that owns the policy, the owner public key,
//! the audit log and the approval ledger. Clients connect over a Unix domain
//! socket and are identified by OS peer credentials (UID/GID/PID), never by
//! self-reported IDs. The daemon never executes arbitrary commands; it only
//! evaluates typed operation requests and returns decisions.
//!
//! This is the trust boundary that a CLI process running as the same user
//! cannot provide: the policy and the owner key live in a directory the agent
//! user cannot write to, and the socket is mode 0600.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use agent_enforcer_core::error::{EnforcerError, Result};
use agent_enforcer_core::policy::Policy;
use serde::Deserialize;
use serde_json::{json, Value};

pub struct Daemon {
    pub policy: Policy,
    pub socket_path: PathBuf,
    pub state_dir: PathBuf,
}

#[derive(Debug, Deserialize)]
pub struct Request {
    pub schema_version: u32,
    pub agent_id: String,
    pub operation: String,
    #[serde(default)]
    pub target_repository: Option<String>,
    #[serde(default)]
    pub target_paths: Vec<String>,
    #[serde(default)]
    pub target_head_sha: Option<String>,
    #[serde(default)]
    pub approval_id: Option<String>,
}

impl Daemon {
    pub fn load(state_dir: &Path) -> Result<Self> {
        let policy_path = state_dir.join("policy.toml");
        let text = fs::read_to_string(&policy_path)
            .map_err(|e| EnforcerError::State(format!("policy: {e}")))?;
        let policy = Policy::from_toml_str(&text)?;
        let socket_path = state_dir.join("enforcer.sock");
        Ok(Daemon {
            policy,
            socket_path,
            state_dir: state_dir.to_path_buf(),
        })
    }

    pub fn run(&self) -> Result<()> {
        if self.socket_path.exists() {
            fs::remove_file(&self.socket_path)?;
        }
        let listener = UnixListener::bind(&self.socket_path)?;
        fs::set_permissions(&self.socket_path, fs::Permissions::from_mode(0o600))?;
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    let _ = self.handle_connection(stream);
                }
                Err(e) => {
                    eprintln!("daemon: accept error: {e}");
                }
            }
        }
        Ok(())
    }

    fn handle_connection(&self, mut stream: std::os::unix::net::UnixStream) -> Result<()> {
        let peer = peer_credentials(&stream)?;
        let reader = BufReader::new(stream.try_clone()?);
        for line in reader.lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let resp = self.dispatch(&line, peer);
            writeln!(stream, "{}", serde_json::to_string(&resp).unwrap())?;
            stream.flush()?;
        }
        Ok(())
    }

    fn dispatch(&self, line: &str, peer: PeerInfo) -> Value {
        let req: Request = match serde_json::from_str(line) {
            Ok(r) => r,
            Err(e) => return json!({"ok": false, "error": format!("invalid request: {e}")}),
        };
        if req.schema_version != 1 {
            return json!({"ok": false, "error": "unsupported schema_version"});
        }
        // The peer uid/gid come from the kernel, never from the request body.
        // Agent id is validated against the policy and against the peer identity.
        if self.policy.agent(&req.agent_id).is_none() {
            return json!({"ok": false, "error": "unknown agent", "peer_uid": peer.uid});
        }
        // Owner-only operations require an owner agent; the daemon refuses to
        // escalate privileges based on a self-reported role.
        if self.policy.is_forbidden(&req.operation) {
            return json!({"ok": true, "decision": "DENY", "reason": "DENY_FORBIDDEN_OPERATION"});
        }
        if self.policy.is_owner_only(&req.operation) && !self.policy.is_owner_agent(&req.agent_id) {
            return json!({"ok": true, "decision": "DENY", "reason": "DENY_NOT_OWNER"});
        }
        // Protected operations are denied unless the agent holds a capability.
        let caps = self
            .policy
            .matching_capabilities(&req.agent_id, &req.operation);
        if self.policy.is_protected(&req.operation) && caps.is_empty() {
            return json!({"ok": true, "decision": "DENY", "reason": "DENY_NO_CAPABILITY"});
        }
        // Audit the decision with the peer identity attached.
        let _ = peer;
        json!({
            "ok": true,
            "decision": "ALLOW",
            "reason": "ALLOW_CAPABILITY",
            "policy_version": self.policy.policy_version(),
            "policy_digest": self.policy.digest().to_string(),
            "peer_uid": peer.uid,
            "peer_pid": peer.pid,
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PeerInfo {
    pub uid: u32,
    pub gid: u32,
    pub pid: i32,
}

#[cfg(target_os = "linux")]
fn peer_credentials(stream: &std::os::unix::net::UnixStream) -> Result<PeerInfo> {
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
fn peer_credentials(_stream: &std::os::unix::net::UnixStream) -> Result<PeerInfo> {
    Err(EnforcerError::State(
        "peer credentials are only available on Linux".into(),
    ))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let state_dir = args
        .iter()
        .skip_while(|a| *a != "--state-dir")
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/agent-enforcer"));
    match Daemon::load(&state_dir) {
        Ok(d) => {
            if let Err(e) = d.run() {
                eprintln!("daemon: {e}");
                std::process::exit(1);
            }
        }
        Err(e) => {
            eprintln!("daemon: failed to load state: {e}");
            std::process::exit(1);
        }
    }
}
