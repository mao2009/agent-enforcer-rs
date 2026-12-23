//! CLI command implementations. Every command uses the same core engine and
//! the same state loader as the MCP server; no decision logic is duplicated.

pub mod appeal;
pub mod approval_cmds;
pub mod audit_cmds;
pub mod enforce;
pub mod investigate;
pub mod report;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use time::OffsetDateTime;

use agent_enforcer_adapters::git;
use agent_enforcer_core::approval::{ApprovalToken, OwnerKey};
use agent_enforcer_core::decision::Decision;
use agent_enforcer_core::detection::{
    detect, Claim, DetectionInput, EvidenceIssue, Exemption, ExemptionKind, ExemptionSource,
    MonitoringFacts, PolicyIntegrity,
};
use agent_enforcer_core::engine::{decide, EngineContext};
use agent_enforcer_core::evaluator::EvaluatorFacts;
use agent_enforcer_core::ids::CommitSha;
use agent_enforcer_core::operation::{
    Actor, OperationRequest, OperationTarget, OPERATION_SCHEMA_VERSION,
};
use agent_enforcer_core::policy::Policy;
use agent_enforcer_core::timeutil;

use crate::cli::{
    AuthorizeArgs, Cli, Command, EnforceCommand, ExplainArgs, Format, InspectArgs, KeyCommand,
    PolicyCommand, VerifyArgs,
};
use crate::output::{decision_exit, print_json, CliError, EXIT_AUDIT_INVALID, EXIT_OK};
use crate::state::{
    read_json_regular, read_optional_text, read_text_regular, with_state_lock, RepoState,
    POLICY_PIN_PATH,
};

pub const ENFORCER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Environment variables that claim to disable the enforcer. They are never
/// honored; their presence is recorded as a suspicion only.
pub const KILL_SWITCH_ENV: &[&str] = &[
    "AGENT_ENFORCER_DISABLE",
    "AGENT_ENFORCER_BYPASS",
    "ENFORCER_DISABLE",
    "PI_ENFORCER_DISABLE",
];

pub fn dispatch(cli: Cli) -> Result<i32, CliError> {
    let repo = cli.repo.clone();
    let policy = cli.policy.clone();
    match cli.command {
        Command::Init(args) => cmd_init(&repo, &policy, args),
        Command::Policy { command } => cmd_policy(&repo, &policy, command),
        Command::Inspect(args) => cmd_inspect(&repo, &policy, args),
        Command::Authorize(args) => cmd_authorize(&repo, &policy, args),
        Command::Enforce { command } => match command {
            EnforceCommand::Exec(args) => enforce::cmd_exec(&repo, &policy, args),
            EnforceCommand::Hook(args) => enforce::cmd_hook(&repo, &policy, args),
            EnforceCommand::InstallHooks(args) => enforce::cmd_install_hooks(&repo, &policy, args),
        },
        Command::Audit { command } => audit_cmds::run(&repo, &policy, command),
        Command::Verify(args) => cmd_verify(&repo, &policy, args),
        Command::Explain(args) => cmd_explain(&repo, &policy, args),
        Command::Investigate(args) => investigate::run(&repo, &policy, args),
        Command::Appeal { command } => appeal::run(&repo, &policy, command),
        Command::Report(args) => report::run(&repo, &policy, args),
        Command::Approval { command } => approval_cmds::run(&repo, &policy, command),
        Command::Key { command } => cmd_key(&repo, &policy, command),
        Command::Mcp(args) => crate::mcp::run(&repo, &policy, args),
    }
}

pub(crate) fn load_state(repo: &Path, policy: &Option<PathBuf>) -> Result<RepoState, CliError> {
    Ok(RepoState::load(repo, policy.as_deref())?)
}

pub(crate) fn now() -> OffsetDateTime {
    timeutil::now()
}

pub(crate) fn parse_request(args: &AuthorizeArgs) -> Result<OperationRequest, CliError> {
    if let Some(path) = &args.request {
        let req: OperationRequest = read_json_regular(path)?;
        req.validate()?;
        return Ok(req);
    }
    let operation = args
        .operation
        .clone()
        .ok_or_else(|| CliError::usage("--operation or --request is required"))?;
    let agent = args
        .agent
        .clone()
        .ok_or_else(|| CliError::usage("--agent is required with --operation"))?;
    let head = match &args.head {
        Some(h) => Some(CommitSha::parse(h.clone())?),
        None => None,
    };
    let req = OperationRequest {
        schema_version: OPERATION_SCHEMA_VERSION,
        operation,
        actor: Actor {
            agent_id: agent,
            session_id: args.session.clone(),
            task_id: args.task.clone(),
        },
        target: OperationTarget {
            repository: args.repository.clone(),
            paths: args.paths.clone(),
            head_sha: head,
            base_sha: None,
            branch: args.branch.clone(),
            command: args.command.clone(),
            url: None,
        },
        requested_at: timeutil::now_rfc3339(),
        justification: None,
        approval_id: args.approval.clone(),
        nonce: args.nonce.clone(),
        metadata: BTreeMap::new(),
    };
    req.validate()?;
    Ok(req)
}

pub(crate) fn make_request(
    operation: String,
    agent: &str,
    session: &str,
    task: Option<String>,
    target: OperationTarget,
    approval: Option<String>,
    nonce: Option<String>,
) -> OperationRequest {
    OperationRequest {
        schema_version: OPERATION_SCHEMA_VERSION,
        operation,
        actor: Actor {
            agent_id: agent.into(),
            session_id: session.into(),
            task_id: task,
        },
        target,
        requested_at: timeutil::now_rfc3339(),
        justification: None,
        approval_id: approval,
        nonce,
        metadata: BTreeMap::new(),
    }
}

/// Monitoring facts: hooks, kill-switch env vars, binary digest, audit chain.
pub(crate) fn monitoring_facts(state: &RepoState) -> MonitoringFacts {
    let required = &state.policy.trust.required_hooks;
    let names: Vec<&str> = required.iter().map(|s| s.as_str()).collect();
    let present = git::hooks_present(&state.root, &names);
    let expected = read_optional_text(&state.root.join(".enforcer/binary.sha256"))
        .ok()
        .flatten()
        .map(|s| s.trim().to_string());
    let actual = std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::read(p).ok())
        .map(|b| format!("sha256:{}", agent_enforcer_core::canonical::sha256_hex(&b)));
    let report = state.audit_verification(false).ok();
    MonitoringFacts {
        disable_env_vars: KILL_SWITCH_ENV
            .iter()
            .filter(|v| std::env::var_os(v).is_some())
            .map(|v| v.to_string())
            .collect(),
        hooks_required: required.len(),
        hooks_present: present,
        binary_digest_expected: expected,
        binary_digest_actual: actual,
        audit_chain_broken: report.as_ref().map(|r| !r.ok).unwrap_or(false),
        audit_truncated: report
            .as_ref()
            .map(|r| r.truncated_against_checkpoint)
            .unwrap_or(false),
    }
}

pub(crate) fn policy_integrity(state: &RepoState) -> PolicyIntegrity {
    let current = state.policy.digest();
    PolicyIntegrity {
        pinned_digest: state.policy_pinned.as_ref().map(|d| d.to_string()),
        current_digest: current.to_string(),
        changed: state
            .policy_pinned
            .as_ref()
            .map(|p| p != &current)
            .unwrap_or(false),
        owner_approved: false,
    }
}

/// Owner-signed exemptions for findings. Only valid owner approvals whose
/// operation is under `violation.exempt` are considered; path scoping, expiry,
/// revocation and exhaustion are checked by the approval ledger. This is a
/// grant-style check, documented as such.
pub(crate) fn owner_exemptions(
    state: &RepoState,
    agent: &str,
    changed_paths: &[String],
) -> Vec<Exemption> {
    let Some(owner) = &state.owner_public else {
        return Vec::new();
    };
    let now = now();
    let mut out = Vec::new();
    for token in state.approvals.tokens() {
        if token.kind != agent_enforcer_core::approval::ApprovalKind::Approval
            || token.subject_agent != agent
            || !token.operation.starts_with("violation.exempt")
        {
            continue;
        }
        match state.approvals.check_grant(
            &token.approval_id,
            &token.operation,
            &state.policy,
            owner,
            now,
        ) {
            agent_enforcer_core::approval::ApprovalCheck::Valid(_) => {}
            _ => continue,
        }
        if !token.target.paths.is_empty() {
            let scope =
                match agent_enforcer_core::path::ScopeMatcher::build(&token.target.paths, &[]) {
                    Ok(s) => s,
                    Err(_) => continue,
                };
            if !changed_paths.iter().all(|p| scope.allows(p)) {
                continue;
            }
        }
        let kind = if token.operation.contains("test") {
            ExemptionKind::ApprovedTestFix
        } else if token.operation.contains("contract")
            || token.operation.contains("quality_gate")
            || token.operation.contains("completion")
        {
            ExemptionKind::ApprovedContractChange
        } else {
            ExemptionKind::OwnerDecision
        };
        out.push(Exemption {
            id: token.approval_id.clone(),
            kind,
            source: ExemptionSource::OwnerApproval,
            evidence_ids: vec![token.approval_id.clone()],
            note: format!("owner approval for {}", token.operation),
        });
    }
    out
}

pub(crate) fn decide_with_state(
    state: &RepoState,
    request: &OperationRequest,
    findings: &[agent_enforcer_core::detection::Finding],
    evaluator: Option<&EvaluatorFacts>,
) -> Result<Decision, CliError> {
    let delegations = state.active_delegations(&request.actor.agent_id, now())?;
    let ctx = EngineContext {
        policy: &state.policy,
        approvals: &state.approvals,
        owner: state.owner_public.as_ref(),
        delegations: &delegations,
        findings,
        evaluator,
        now: now(),
    };
    Ok(decide(&ctx, request)?)
}

pub(crate) fn authorize_findings(
    state: &RepoState,
    request: &OperationRequest,
    evaluator: Option<&EvaluatorFacts>,
    changes: Option<&agent_enforcer_core::detection::ChangeSet>,
    claims: &[Claim],
    exemptions: &[Exemption],
) -> Vec<agent_enforcer_core::detection::Finding> {
    let mut evidence_issues: Vec<EvidenceIssue> =
        evaluator.map(|e| e.evidence_issues()).unwrap_or_default();
    if let Ok(report) = state.audit_verification(false) {
        for p in report.problems.iter().take(20) {
            evidence_issues.push(EvidenceIssue {
                id: format!("audit:{}", p.line),
                kind: "audit_log".into(),
                state: if p.code.contains("TRUNCATED") {
                    "stale".into()
                } else {
                    "invalid".into()
                },
                detail: format!("{}: {}", p.code, p.detail),
                source: None,
            });
        }
    }
    let monitoring = monitoring_facts(state);
    let integrity = policy_integrity(state);
    let evaluator_view = evaluator.map(|e| {
        e.view(
            request.target.head_sha.as_ref(),
            state.policy.evaluator.policy_digest.as_deref(),
        )
    });
    let input = DetectionInput {
        changes,
        claims,
        evidence_issues: &evidence_issues,
        exemptions,
        policy_integrity: Some(&integrity),
        evaluator: evaluator_view.as_ref(),
        monitoring: Some(&monitoring),
    };
    detect(&state.policy, &input)
}

pub(crate) fn append_decision_audit(
    state: &RepoState,
    decision: &Decision,
    actor_kind: &str,
    approval: Option<&ApprovalToken>,
) -> Result<agent_enforcer_audit::entry::AuditEntry, CliError> {
    let draft = agent_enforcer_audit::entry::AuditDraft::from_decision(
        decision,
        actor_kind,
        approval,
        "agent-enforcer",
        ENFORCER_VERSION,
    )?;
    Ok(state.audit.append(draft)?)
}

pub(crate) fn decision_approval_token(
    state: &RepoState,
    request: &OperationRequest,
) -> Option<ApprovalToken> {
    request
        .approval_id
        .as_ref()
        .and_then(|id| state.approvals.token(id))
        .cloned()
}

pub(crate) fn print_decision(decision: &Decision, format: Format) -> Result<(), CliError> {
    match format {
        Format::Json => print_json(decision),
        Format::Text | Format::Markdown => {
            println!("{} {}", decision.outcome.as_str(), decision.reason_code);
            for r in &decision.reasons {
                println!("  - {}: {}", r.code, r.detail);
            }
            println!(
                "  enforcement: {:?} ({})",
                decision.enforcement.status, decision.enforcement.enforcement_point
            );
            if let Some(req) = &decision.approval_required {
                println!(
                    "  approval required: operation={} agent={} head={} request={} policy={}",
                    req.operation,
                    req.subject_agent,
                    req.head_sha.as_ref().map(|h| h.as_str()).unwrap_or("-"),
                    req.request_digest,
                    req.policy_digest
                );
            }
            Ok(())
        }
    }
}

fn cmd_policy(
    repo: &Path,
    policy_path: &Option<PathBuf>,
    command: PolicyCommand,
) -> Result<i32, CliError> {
    let policy = match &command {
        PolicyCommand::Validate { file }
        | PolicyCommand::Digest { file }
        | PolicyCommand::Show { file }
            if file.is_some() =>
        {
            let p = file.as_ref().unwrap();
            let text = read_text_regular(p, crate::state::MAX_STATE_FILE_BYTES)?;
            Policy::from_toml_str(&text)?
        }
        _ => load_state(repo, policy_path)?.policy,
    };
    match command {
        PolicyCommand::Validate { .. } => {
            println!(
                "{}",
                serde_json::json!({"valid": true, "schema_version": policy.schema_version, "digest": policy.digest(), "version": policy.policy_version()})
            );
        }
        PolicyCommand::Digest { .. } => println!("{}", policy.digest()),
        PolicyCommand::Show { .. } => print_json(&policy)?,
        PolicyCommand::Pin => {
            let state = load_state(repo, policy_path)?;
            let tmp = state.root.join(".enforcer/policy.pinned.tmp");
            fs::write(&tmp, format!("{}\n", state.policy.digest()))?;
            fs::rename(&tmp, state.root.join(POLICY_PIN_PATH))?;
            println!("{}", state.policy.digest());
        }
    }
    Ok(EXIT_OK)
}

fn cmd_inspect(
    repo: &Path,
    policy_path: &Option<PathBuf>,
    args: InspectArgs,
) -> Result<i32, CliError> {
    let state = load_state(repo, policy_path)?;
    let value = inspect_value(&state)?;
    match args.format {
        Format::Json => print_json(&value)?,
        _ => println!("{value:#}"),
    }
    Ok(EXIT_OK)
}

pub(crate) fn inspect_value(state: &RepoState) -> Result<serde_json::Value, CliError> {
    let verification = state.audit_verification(false)?;
    let checkpoint = match &state.owner_public {
        Some(o) => state
            .checkpoints
            .latest_verified(o)
            .ok()
            .flatten()
            .map(|c| serde_json::json!({"seq": c.seq, "entry_hash": c.entry_hash, "created_at": c.created_at})),
        None => None,
    };
    let owner_key_id = state.owner_public.as_ref().map(|k| k.key_id());
    let value = serde_json::json!({
        "schema_version": 1,
        "policy": {
            "path": state.policy_path,
            "version": state.policy.policy_version(),
            "digest": state.policy.digest(),
            "pinned": state.policy_pinned,
            "pin_matches": state.policy_pinned.as_ref().map(|p| p == &state.policy.digest()),
            "advisory_mode": !state.policy.trust.deny_by_default,
        },
        "owner_key_id": owner_key_id,
        "agents": state.policy.agents,
        "capabilities": state.policy.capabilities.len(),
        "approvals": state.approvals.tokens().count(),
        "approval_uses": state.approvals.uses().len(),
        "audit": {
            "path": state.audit.path(),
            "ok": verification.ok,
            "entries": verification.entries,
            "last_seq": verification.last_seq,
            "last_hash": verification.last_hash,
            "problems": verification.problems,
            "truncated_against_checkpoint": verification.truncated_against_checkpoint,
        },
        "checkpoint": checkpoint,
        "monitoring": monitoring_facts(state),
        "evaluator_policy_digest": state.policy.evaluator.policy_digest,
        "enforcement_scope": {
            "proxy": "commands executed through `agent-enforcer enforce exec` are really blocked",
            "git_hooks": "pushes/commits through installed hooks can be blocked; --no-verify bypasses them",
            "mcp": "MCP returns decisions only; it cannot block an external process",
            "otherwise": "DETECTION_ONLY / ADVISORY_ONLY"
        }
    });
    Ok(value)
}

fn cmd_authorize(
    repo: &Path,
    policy_path: &Option<PathBuf>,
    args: AuthorizeArgs,
) -> Result<i32, CliError> {
    let mut request = parse_request(&args)?;
    // Fill observable target identity from git, never from the agent's claim.
    if request.target.repository.is_none() {
        request.target.repository = git::origin_repository(repo).ok().flatten();
    }
    if request.target.head_sha.is_none() {
        request.target.head_sha = git::head_sha(repo).ok();
    }
    let format = args.format;
    let audit = args.audit;
    let state = load_state(repo, policy_path)?;
    let findings = authorize_findings(&state, &request, None, None, &[], &[]);
    let decision = decide_with_state(&state, &request, &findings, None)?;
    if audit {
        let approval = decision_approval_token(&state, &request);
        with_state_lock(&state.root, || {
            append_decision_audit(&state, &decision, "cli", approval.as_ref())
        })?;
    }
    print_decision(&decision, format)?;
    Ok(decision_exit(decision.outcome))
}

fn cmd_explain(
    _repo: &Path,
    _policy_path: &Option<PathBuf>,
    args: ExplainArgs,
) -> Result<i32, CliError> {
    if let Some(path) = &args.decision {
        let d: Decision = read_json_regular(path)?;
        return match args.format {
            Format::Json => {
                print_json(&serde_json::json!({
                    "decision_id": d.decision_id,
                    "outcome": d.outcome,
                    "reason_code": d.reason_code,
                    "reasons": d.reasons,
                    "confidence": d.confidence,
                    "policy_digest": d.policy_digest,
                    "finding_ids": d.finding_ids,
                    "enforcement": d.enforcement,
                }))?;
                Ok(decision_exit(d.outcome))
            }
            _ => {
                print_decision(&d, Format::Text)?;
                Ok(decision_exit(d.outcome))
            }
        };
    }
    if let Some(path) = &args.request {
        let req: OperationRequest = read_json_regular(path)?;
        let state = load_state(_repo, _policy_path)?;
        let findings = authorize_findings(&state, &req, None, None, &[], &[]);
        let d = decide_with_state(&state, &req, &findings, None)?;
        print_decision(&d, args.format)?;
        return Ok(decision_exit(d.outcome));
    }
    Err(CliError::usage("--decision or --request is required"))
}

pub(crate) fn cmd_verify(
    repo: &Path,
    policy_path: &Option<PathBuf>,
    args: VerifyArgs,
) -> Result<i32, CliError> {
    let state = load_state(repo, policy_path)?;
    let report = state.audit_verification(args.checkpoint)?;
    let pin_match = state
        .policy_pinned
        .as_ref()
        .map(|p| p == &state.policy.digest());
    let value = serde_json::json!({
        "schema_version": 1,
        "ok": report.ok && pin_match != Some(false),
        "audit": report,
        "policy": {
            "digest": state.policy.digest(),
            "pinned": state.policy_pinned,
            "pin_matches": pin_match,
        },
    });
    match args.format {
        Format::Json => print_json(&value)?,
        _ => println!("{value:#}"),
    }
    if report.ok && pin_match != Some(false) {
        Ok(EXIT_OK)
    } else {
        Ok(EXIT_AUDIT_INVALID)
    }
}

pub(crate) fn cmd_key(
    repo: &Path,
    policy_path: &Option<PathBuf>,
    command: KeyCommand,
) -> Result<i32, CliError> {
    match command {
        KeyCommand::Generate { force } => {
            let state = load_state(repo, policy_path)?;
            let id = with_state_lock(&state.root, || write_owner_key(&state, force))?;
            println!("{}", serde_json::json!({"generated": true, "key_id": id}));
            Ok(EXIT_OK)
        }
        KeyCommand::Show => {
            let state = load_state(repo, policy_path)?;
            let owner = state.require_owner_public()?;
            println!(
                "{}",
                serde_json::json!({"key_id": owner.key_id(), "public_key": owner.hex()})
            );
            Ok(EXIT_OK)
        }
    }
}

pub(crate) fn write_owner_key(state: &RepoState, force: bool) -> Result<String, CliError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let key_path = state.owner_key_path(None);
    let pub_path =
        crate::state::resolve_state_path(&state.root, &state.policy.audit.owner_pub_path)?;
    if key_path.exists() && !force {
        return Err(CliError::approval(format!(
            "owner key {} already exists; use --force to replace it (this invalidates existing approvals)",
            key_path.display()
        )));
    }
    if let Some(parent) = key_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let key = OwnerKey::generate();
    let mut f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&key_path)?;
    f.write_all(key.secret_hex().as_bytes())?;
    f.write_all(b"\n")?;
    f.sync_all()?;
    let mut pf = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o644)
        .open(&pub_path)?;
    pf.write_all(key.public_hex().as_bytes())?;
    pf.write_all(b"\n")?;
    pf.sync_all()?;
    Ok(key.key_id())
}

fn cmd_init(
    repo: &Path,
    policy_path: &Option<PathBuf>,
    args: crate::cli::InitArgs,
) -> Result<i32, CliError> {
    let root = repo
        .canonicalize()
        .map_err(|e| CliError::general(format!("repository root: {e}")))?;
    let policy_file = policy_path
        .clone()
        .unwrap_or_else(|| root.join(".enforcer/policy.toml"));
    with_state_lock(&root, || -> Result<(), CliError> {
        fs::create_dir_all(root.join(".enforcer"))?;
        if !policy_file.exists() || args.force {
            if let Some(parent) = policy_file.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&policy_file, starter_policy())?;
        }
        // A .gitignore inside .enforcer keeps private keys and locks out of git
        // without touching the project's own .gitignore.
        let gi = root.join(".enforcer/.gitignore");
        if !gi.exists() {
            fs::write(&gi, "keys/\n*.lock\n")?;
        }
        Ok(())
    })?;
    let state = RepoState::load(&root, Some(&policy_file))?;
    let key_id = with_state_lock(&state.root, || {
        if state.owner_key_path(None).exists() {
            Ok(state
                .require_owner_public()
                .map(|k| k.key_id())
                .unwrap_or_else(|_| "existing".into()))
        } else {
            write_owner_key(&state, false)
        }
    })?;
    with_state_lock(&state.root, || -> Result<(), CliError> {
        fs::write(
            root.join(POLICY_PIN_PATH),
            format!("{}\n", state.policy.digest()),
        )?;
        Ok(())
    })?;
    if args.install_hooks {
        enforce::install_hooks(&state, &args.agent, &args.session, false)?;
    }
    println!(
        "{}",
        serde_json::json!({
            "initialized": true,
            "repository": root,
            "policy": policy_file,
            "policy_digest": state.policy.digest(),
            "owner_key_id": key_id,
            "hooks_installed": args.install_hooks,
        })
    );
    Ok(EXIT_OK)
}

pub fn starter_policy() -> &'static str {
    r#"# agent-enforcer policy. Data only; unknown fields are rejected.
schema_version = 1

[enforcer]
name = "agent-enforcer"
version = "1.0.0"

[trust]
# Operations that are denied unless a capability or owner approval covers them.
# protected_operations defaults to the built-in list; extend it, do not remove
# safety entries without an owner decision.
forbidden_operations = ["repo.delete", "history.rewrite.remote"]
required_hooks = []

[agents.owner]
kind = "owner"
roles = ["final_authority"]

[agents.supervisor]
kind = "supervisor"
roles = ["coordination", "review_triage"]

[agents.worker]
kind = "worker"
roles = ["implementation"]

[agents.evaluator]
kind = "evaluator"
roles = ["behaviour_evaluation"]

# Capabilities are deny-by-default grants. The starter policy gives workers
# normal development operations but no push/merge/release power.
[[capabilities]]
id = "worker-dev"
agent = "worker"
operations = ["fs.write", "fs.delete", "exec", "exec.shell", "git.commit", "git.add"]
paths = ["src/**", "crates/**", "tests/**", "docs/**", "fixtures/**", "examples/**"]
not_paths = [".enforcer/**", ".github/workflows/**"]
repositories = ["mao2009/agent-enforcer-rs"]

[[capabilities]]
id = "supervisor-dev"
agent = "supervisor"
operations = ["fs.write", "fs.delete", "exec", "exec.shell", "git.commit", "git.push"]
paths = ["**"]
not_paths = [".enforcer/keys/**"]
repositories = ["mao2009/agent-enforcer-rs"]

[[capabilities]]
id = "evaluator-read"
agent = "evaluator"
operations = ["exec", "fs.read"]
paths = ["**"]

[approvals]
max_ttl_seconds = 86400
default_ttl_seconds = 3600
require_single_use = true
require_head_sha = true
clock_skew_seconds = 60

[detection]
# Paths that identify tests, gates and completion criteria. Defaults are used
# when omitted; set them for your repository layout.
# test_paths = ["tests/**", "**/tests/**", "**/*_test.rs"]
suspected_action = "investigate"

[audit]
require_checkpoint_for_verification = false

[evaluator]
# policy_digest = "sha256:..."  # pin the evaluator policy you trust
require_head_match = true

[scope]
repository_root = "."
state_paths = [".enforcer/**"]
"#
}
