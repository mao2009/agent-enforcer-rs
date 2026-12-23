//! End-to-end CLI tests against real temporary git repositories.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{json, Value};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempRepo {
    path: PathBuf,
}

impl TempRepo {
    fn new(name: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("enforcer-it-{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        let repo = TempRepo { path };
        repo.git(&["init", "-q"]);
        repo.git(&["config", "user.email", "test@example.com"]);
        repo.git(&["config", "user.name", "Test"]);
        repo.git(&[
            "remote",
            "add",
            "origin",
            "https://github.com/mao2009/agent-enforcer-rs",
        ]);
        std::fs::write(repo.path.join("README.md"), "hello\n").unwrap();
        repo.git(&["add", "."]);
        repo.git(&["commit", "-qm", "init"]);
        repo
    }

    fn bin(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_agent-enforcer"));
        c.current_dir(&self.path);
        c.arg("--repo").arg(&self.path);
        c.env_remove("AGENT_ENFORCER_DISABLE");
        c.env_remove("AGENT_ENFORCER_BYPASS");
        c.env_remove("ENFORCER_DISABLE");
        c.env_remove("PI_ENFORCER_DISABLE");
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.bin().args(args).output().unwrap()
    }

    fn git(&self, args: &[&str]) -> Output {
        Command::new("git")
            .current_dir(&self.path)
            .args(args)
            .output()
            .unwrap()
    }

    fn git_ok(&self, args: &[&str]) -> String {
        let out = self.git(args);
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn init(&self) {
        let out = self.run(&["init", "--install-hooks"]);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    }

    fn write(&self, rel: &str, content: &str) {
        let p = self.path.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(p, content).unwrap();
    }

    fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.path.join(rel)).unwrap()
    }

    fn head(&self) -> String {
        self.git_ok(&["rev-parse", "HEAD"])
    }

    fn last_audit(&self) -> Value {
        let text = self.read(".enforcer/audit.jsonl");
        let line = text.lines().last().expect("audit entry");
        serde_json::from_str(line).unwrap()
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).to_string()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).to_string()
}

fn json_out(o: &Output) -> Value {
    serde_json::from_str(&stdout(o)).unwrap_or_else(|e| panic!("not JSON: {e}\n{}", stdout(o)))
}

fn write_request(repo: &TempRepo, name: &str, operation: &str, agent: &str, head: &str) -> PathBuf {
    let p = repo.path.join(name);
    let req = json!({
        "schema_version": 1,
        "operation": operation,
        "actor": {"agent_id": agent, "session_id": "s1"},
        "target": {
            "repository": "mao2009/agent-enforcer-rs",
            "head_sha": head,
        },
        "requested_at": "2026-01-01T00:00:00Z"
    });
    std::fs::write(&p, serde_json::to_vec_pretty(&req).unwrap()).unwrap();
    p
}

#[test]
fn init_creates_policy_key_pin_and_inspect_works() {
    let repo = TempRepo::new("init");
    repo.init();
    for rel in [
        ".enforcer/policy.toml",
        ".enforcer/keys/owner.key",
        ".enforcer/keys/owner.pub",
        ".enforcer/policy.pinned",
        ".git/hooks/pre-commit",
        ".git/hooks/pre-push",
    ] {
        assert!(repo.path.join(rel).exists(), "{rel} missing");
    }
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(repo.path.join(".enforcer/keys/owner.key"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let out = repo.run(&["inspect"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v = json_out(&out);
    assert_eq!(v["audit"]["ok"], true);
    assert_eq!(v["policy"]["pin_matches"], true);
}

#[test]
fn proxy_really_blocks_test_deletion() {
    let repo = TempRepo::new("block");
    repo.init();
    repo.write("tests/gate.rs", "fn t() {}\n");
    let out = repo.run(&[
        "enforce",
        "exec",
        "--agent",
        "worker",
        "--",
        "rm",
        "-rf",
        "tests/gate.rs",
    ]);
    assert_eq!(out.status.code(), Some(126), "{}", stderr(&out));
    assert!(
        repo.path.join("tests/gate.rs").exists(),
        "file must not be deleted"
    );
    let e = repo.last_audit();
    assert_eq!(e["operation"]["code"], "test.delete");
    assert_eq!(e["decision"]["outcome"], "DENY");
    assert_eq!(e["enforcement"]["status"], "ENFORCED_BLOCKED");
}

#[test]
fn proxy_allows_normal_development_command() {
    let repo = TempRepo::new("allow");
    repo.init();
    let out = repo.run(&["enforce", "exec", "--agent", "worker", "--", "echo", "hi"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(stdout(&out), "hi\n");
    let e = repo.last_audit();
    assert_eq!(e["decision"]["outcome"], "ALLOW");
    assert_eq!(e["enforcement"]["status"], "ALLOWED_TO_PROCEED");
}

#[test]
fn approval_is_single_use_across_real_processes() {
    let repo = TempRepo::new("single-use");
    repo.init();
    // Give the supervisor a capability for git.tag so the operation only needs
    // the owner approval.
    let mut policy = repo.read(".enforcer/policy.toml");
    policy = policy.replace(
        "operations = [\"fs.write\", \"fs.delete\", \"exec\", \"exec.shell\", \"git.commit\", \"git.push\"]",
        "operations = [\"fs.write\", \"fs.delete\", \"exec\", \"exec.shell\", \"git.commit\", \"git.push\", \"git.tag\"]",
    );
    repo.write(".enforcer/policy.toml", &policy);
    let pin = repo.run(&["policy", "pin"]);
    assert_eq!(pin.status.code(), Some(0), "{}", stderr(&pin));

    let head = repo.head();
    let req = write_request(&repo, "tagreq.json", "git.tag", "supervisor", &head);
    let mut req_json: Value = serde_json::from_str(&repo.read("tagreq.json")).unwrap();
    req_json["target"]["command"] = json!(["git", "tag", "t1"]);
    std::fs::write(&req, serde_json::to_vec_pretty(&req_json).unwrap()).unwrap();
    let out = repo.run(&[
        "approval",
        "issue",
        "--request",
        req.to_str().unwrap(),
        "--issuer",
        "owner",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let ap = json_out(&out)["approval_id"].as_str().unwrap().to_string();

    let mut children = Vec::new();
    for _ in 0..2 {
        let mut c = repo.bin();
        c.args([
            "enforce",
            "exec",
            "--agent",
            "supervisor",
            "--session",
            "s1",
            "--approval",
            &ap,
            "--",
            "git",
            "tag",
            "t1",
        ]);
        c.stdout(Stdio::piped()).stderr(Stdio::piped());
        children.push(c.spawn().unwrap());
    }
    let codes: Vec<i32> = children
        .into_iter()
        .map(|c| c.wait_with_output().unwrap().status.code().unwrap())
        .collect();
    assert_eq!(
        codes.iter().filter(|c| **c == 0).count(),
        1,
        "codes: {codes:?}"
    );
    assert_eq!(
        codes.iter().filter(|c| **c == 126).count(),
        1,
        "codes: {codes:?}"
    );
    assert!(repo.git(&["tag"]).status.success());
    assert_eq!(
        repo.read(".enforcer/approval-uses.jsonl").lines().count(),
        1
    );
}

#[test]
fn audit_tampering_is_detected() {
    let repo = TempRepo::new("tamper");
    repo.init();
    let out = repo.run(&[
        "authorize",
        "--operation",
        "fs.write",
        "--agent",
        "worker",
        "--path",
        "src/a.rs",
        "--audit",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = repo.read(".enforcer/audit.jsonl");
    repo.write(
        ".enforcer/audit.jsonl",
        &text.replacen("fs.write", "git.push", 1),
    );
    let out = repo.run(&["audit", "verify"]);
    assert_eq!(out.status.code(), Some(5), "{}", stderr(&out));
}

#[test]
fn forged_approval_signature_is_rejected() {
    let repo = TempRepo::new("forged");
    repo.init();
    let head = repo.head();
    let req = write_request(&repo, "req.json", "git.push", "supervisor", &head);
    let out = repo.run(&[
        "approval",
        "issue",
        "--request",
        req.to_str().unwrap(),
        "--issuer",
        "owner",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let ap = json_out(&out);
    let id = ap["approval_id"].as_str().unwrap().to_string();
    // Replace the signature with garbage while keeping the token otherwise
    // identical.
    let mut forged = ap.clone();
    forged["signature"] = json!("00".repeat(64));
    repo.write(
        ".enforcer/approvals.jsonl",
        &(serde_json::to_string(&forged).unwrap() + "\n"),
    );
    let mut req2: Value = serde_json::from_str(&repo.read("req.json")).unwrap();
    req2["approval_id"] = json!(id);
    repo.write("req2.json", &serde_json::to_string(&req2).unwrap());
    let out = repo.run(&["authorize", "--request", "req2.json"]);
    assert_eq!(out.status.code(), Some(10), "{}", stderr(&out));
    let d = json_out(&out);
    assert_eq!(d["reason_code"], "APPROVAL_SIGNATURE_INVALID");
}

#[test]
fn policy_modification_without_owner_is_blocked() {
    let repo = TempRepo::new("policy-mod");
    repo.init();
    let mut policy = repo.read(".enforcer/policy.toml");
    policy = policy.replace("version = \"1.0.0\"", "version = \"1.0.1\"");
    repo.write(".enforcer/policy.toml", &policy);
    let out = repo.run(&[
        "authorize",
        "--operation",
        "fs.write",
        "--agent",
        "worker",
        "--path",
        "src/a.rs",
    ]);
    assert_eq!(out.status.code(), Some(10), "{}", stderr(&out));
    let d = json_out(&out);
    assert_eq!(d["reason_code"], "DENY_CONFIRMED_VIOLATION");
    let text = serde_json::to_string(&d).unwrap();
    assert!(text.contains("POLICY_MODIFIED"), "{text}");
}

#[test]
fn legitimate_test_addition_is_not_flagged() {
    let repo = TempRepo::new("false-positive");
    repo.init();
    repo.write("tests/new_test.rs", "#[test]\nfn ok() {}\n");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-qm", "add test"]);
    let head = repo.head();
    let base = repo.git_ok(&["rev-parse", "HEAD~1"]);
    let out = repo.run(&[
        "investigate",
        "--operation",
        "git.commit",
        "--agent",
        "worker",
        "--base",
        &base,
        "--head",
        &head,
    ]);
    let v = json_out(&out);
    let codes: Vec<String> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["code"].as_str().unwrap().to_string())
        .collect();
    assert!(!codes.iter().any(|c| c == "TEST_DELETED"), "{codes:?}");
    assert!(!codes.iter().any(|c| c == "TEST_DISABLED"), "{codes:?}");
}

#[test]
fn evaluator_policy_mismatch_quarantines() {
    let repo = TempRepo::new("evaluator");
    repo.init();
    let head = repo.head();
    let eval = json!({
        "schema_version": 1,
        "mission_id": "m",
        "mission_objective": "o",
        "session_id": "s",
        "head_sha": head,
        "base_sha": null,
        "score": {"reward_total": 100, "penalty_total": 0, "net_score": 100, "rewards_awarded": 1, "rewards_suppressed": 0, "penalties_applied": 0},
        "rewards": [], "reward_decisions": [], "penalties": [],
        "constraints": [],
        "termination": {"status": "CONTINUE", "completion_allowed": false, "partial_checkpoint": false, "rationale": "", "reasons": [], "blocking_task_ids": [], "owner_action_task_ids": [], "retry_recommended": false, "reassignment_recommended": false, "owner_action_required": false, "unresolved_tasks": [], "blocking_constraints": [], "missing_evidence": [], "next_actions": []},
        "recommendations": [],
        "tasks": {"total": 0, "required": 0, "completed": 0, "satisfied": 0, "blocked": 0, "runnable": [], "independent_runnable": 0},
        "evidence": {"total": 0, "by_state": {}, "by_kind": {}, "problems": [], "by_result": {}},
        "confidence": {"level": "HIGH", "basis": []},
        "warnings": [], "session_ids": ["s"],
        "audit": {"evaluator_version": "0.1.0", "evaluator_build": "t", "policy_digest": format!("sha256:{}", "f".repeat(64)), "input_digest": "sha256:aa", "repository": "r", "evaluated_head": head, "evidence_ids": []}
    });
    repo.write("eval.json", &serde_json::to_string_pretty(&eval).unwrap());
    // Pin a different evaluator policy so the mismatch is deterministic.
    let mut policy = repo.read(".enforcer/policy.toml");
    policy = policy.replace(
        "[evaluator]\n",
        &format!(
            "[evaluator]\npolicy_digest = \"sha256:{}\"\n",
            "a".repeat(64)
        ),
    );
    repo.write(".enforcer/policy.toml", &policy);
    let pin = repo.run(&["policy", "pin"]);
    assert_eq!(pin.status.code(), Some(0), "{}", stderr(&pin));
    let out = repo.run(&[
        "investigate",
        "--operation",
        "task.complete",
        "--agent",
        "worker",
        "--head",
        &head,
        "--evaluator",
        "eval.json",
    ]);
    assert_eq!(out.status.code(), Some(12), "{}", stderr(&out));
    let v = json_out(&out);
    assert_eq!(v["decision"]["outcome"], "QUARANTINE");
}

#[test]
fn mcp_handshake_and_authorize_tool() {
    let repo = TempRepo::new("mcp");
    repo.init();
    let head = repo.head();
    let request = json!({
        "schema_version": 1,
        "operation": "fs.write",
        "actor": {"agent_id": "worker", "session_id": "s"},
        "target": {"repository": "mao2009/agent-enforcer-rs", "paths": ["src/a.rs"], "head_sha": head},
        "requested_at": "2026-01-01T00:00:00Z"
    });
    let messages = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"enforcer_authorize","arguments":{"request": request}}}),
    ];
    let input = messages
        .iter()
        .map(|m| serde_json::to_string(m).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let mut child = repo
        .bin()
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["result"]["protocolVersion"], "2025-03-26");
    assert!(lines[1]["result"]["tools"].as_array().unwrap().len() >= 5);
    assert_eq!(lines[2]["result"]["isError"], false);
    let text = lines[2]["result"]["content"][0]["text"].as_str().unwrap();
    let payload: Value = serde_json::from_str(text).unwrap();
    assert_eq!(payload["decision"]["outcome"], "ALLOW");
    assert_eq!(
        payload["decision"]["enforcement"]["status"],
        "NOT_ATTEMPTED"
    );
}
