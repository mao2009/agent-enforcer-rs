//! Enforcement points: the process proxy and git hooks.
//!
//! These are the only places that may set an enforcement status other than
//! NOT_ATTEMPTED, and they set it from what actually happened (child not
//! started, hook exited non-zero, child exit code), never from the decision
//! alone.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use agent_enforcer_adapters::command;
use agent_enforcer_core::approval::ApprovalKind;
use agent_enforcer_core::decision::{Decision, EnforcementRecord};
use agent_enforcer_core::operation::OperationTarget;

use crate::cli::Format;
use crate::cli::{ExecArgs, HookArgs, InstallHooksArgs};
use crate::commands::{
    append_decision_audit, authorize_findings, decide_with_state, load_state, make_request,
    monitoring_facts, print_decision,
};
use crate::output::{CliError, EXIT_COMMAND_BLOCKED, EXIT_OK};
use crate::state::{with_state_lock, RepoState};

pub fn cmd_exec(
    repo: &Path,
    policy_path: &Option<PathBuf>,
    args: ExecArgs,
) -> Result<i32, CliError> {
    if args.command.is_empty() {
        return Err(CliError::usage("no command given"));
    }
    let root = repo
        .canonicalize()
        .map_err(|e| CliError::general(format!("repository root: {e}")))?;
    // Reads the policy and git state; no lock is held while the child runs.
    let state = load_state(&root, policy_path)?;
    let classification = command::classify(&args.command, &root, &state.policy)?;
    let mut target = classification.target.clone();
    target.command = args.command.clone();
    let request = make_request(
        classification.operation.clone(),
        &args.agent,
        &args.session,
        args.task.clone(),
        target,
        args.approval.clone(),
        args.nonce.clone(),
    );
    request.validate()?;

    let (decision, run) = with_state_lock(
        &state.root,
        || -> Result<(Decision, bool), CliError> {
            let state = load_state(&root, policy_path)?;
            let findings = authorize_findings(&state, &request, None, None, &[], &[]);
            let mut decision = decide_with_state(&state, &request, &findings, None)?;
            let approval = crate::commands::decision_approval_token(&state, &request);
            if decision.may_proceed() {
                // Consume a single-use approval before the child starts. This is
                // inside the state lock, so two concurrent processes cannot both
                // succeed.
                let consumed = consume_approval(&state, &request)?;
                decision.record_enforcement(EnforcementRecord::allowed("process-proxy", None));
                append_decision_audit(
                    &state,
                    &decision,
                    "cli-proxy",
                    consumed.as_ref().or(approval.as_ref()),
                )?;
                Ok((decision, true))
            } else if args.advisory && !state.policy.trust.deny_by_default {
                decision.record_enforcement(EnforcementRecord::observed(
                "process-proxy",
                "advisory mode: the operation is not blocked, and the denial is recorded as not enforced",
            ));
                append_decision_audit(&state, &decision, "cli-proxy", approval.as_ref())?;
                Ok((decision, true))
            } else {
                decision.record_enforcement(EnforcementRecord::blocked(
                    "process-proxy",
                    format!(
                        "operation {} not permitted: {}",
                        request.operation, decision.reason_code
                    ),
                ));
                append_decision_audit(&state, &decision, "cli-proxy", approval.as_ref())?;
                Ok((decision, false))
            }
        },
    )?;

    if !run {
        eprintln!(
            "agent-enforcer: BLOCKED [{}] {}",
            decision.reason_code,
            decision
                .reasons
                .iter()
                .map(|r| r.detail.clone())
                .collect::<Vec<_>>()
                .join("; ")
        );
        if let Some(req) = &decision.approval_required {
            eprintln!(
                "agent-enforcer: approval required: operation={} head={} request_digest={} policy_digest={}",
                req.operation,
                req.head_sha.as_ref().map(|h| h.as_str()).unwrap_or("-"),
                req.request_digest,
                req.policy_digest
            );
        }
        return Ok(EXIT_COMMAND_BLOCKED);
    }

    let status = Command::new(&args.command[0])
        .args(&args.command[1..])
        .current_dir(&state.root)
        .status();
    let code = match status {
        Ok(s) => s.code().unwrap_or(1),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("agent-enforcer: command not found: {}", args.command[0]);
            127
        }
        Err(e) => {
            eprintln!("agent-enforcer: cannot execute command: {e}");
            127
        }
    };

    // Record the actual result. Best effort: the child has already run, so a
    // failure here is reported but cannot undo it.
    record_exec_result(&state, &decision, code);
    Ok(code)
}


fn record_exec_result(state: &RepoState, decision: &Decision, code: i32) {
    let result = with_state_lock(&state.root, || -> Result<(), CliError> {
        let mut d = decision.clone();
        d.enforcement = EnforcementRecord::allowed("process-proxy", Some(code));
        let draft = agent_enforcer_audit::entry::AuditDraft::from_decision(
            &d,
            "cli-proxy",
            None,
            "agent-enforcer",
            crate::commands::ENFORCER_VERSION,
        )?;
        let mut draft = draft;
        draft.operation.code = "enforcement.result".into();
        draft
            .metadata
            .insert("child_exit_code".into(), code.to_string());
        state.audit.append(draft)?;
        Ok(())
    });
    if let Err(e) = result {
        eprintln!("agent-enforcer: warning: could not record execution result: {e:?}");
    }
}

fn consume_approval(
    state: &RepoState,
    request: &agent_enforcer_core::operation::OperationRequest,
) -> Result<Option<agent_enforcer_core::approval::ApprovalToken>, CliError> {
    let Some(id) = &request.approval_id else {
        return Ok(None);
    };
    let Some(token) = state.approvals.token(id) else {
        return Ok(None);
    };
    if token.kind != ApprovalKind::Approval {
        return Ok(None);
    }
    let owner = state.require_owner_public()?;
    match state
        .approvals
        .check(request, &state.policy, owner, crate::commands::now())
    {
        agent_enforcer_core::approval::ApprovalCheck::Valid(v) => {
            let use_rec = state.approvals.make_use(
                &v.token,
                request,
                &state.policy,
                crate::commands::now(),
            )?;
            crate::state::append_json_line(&state.approval_uses_path()?, &use_rec)?;
            Ok(Some(v.token))
        }
        agent_enforcer_core::approval::ApprovalCheck::Invalid { code, detail, .. } => {
            Err(CliError::approval(format!("{code}: {detail}")))
        }
        agent_enforcer_core::approval::ApprovalCheck::Missing { .. } => Ok(None),
    }
}

pub fn cmd_hook(
    repo: &Path,
    policy_path: &Option<PathBuf>,
    args: HookArgs,
) -> Result<i32, CliError> {
    let root = repo
        .canonicalize()
        .map_err(|e| CliError::general(format!("repository root: {e}")))?;
    if args.name != "pre-push" && args.name != "pre-commit" {
        return Err(CliError::usage(format!(
            "unsupported hook {:?} (pre-commit, pre-push)",
            args.name
        )));
    }
    let agent = args
        .agent
        .clone()
        .ok_or_else(|| CliError::usage("--agent or AGENT_ENFORCER_AGENT is required in a hook"))?;
    let mut stdin = String::new();
    let _ = std::io::stdin().take(1 << 20).read_to_string(&mut stdin);

    let state = load_state(&root, policy_path)?;
    let (operation, head) = if args.name == "pre-push" {
        let head = stdin
            .lines()
            .filter_map(|l| l.split_whitespace().nth(1))
            .find(|sha| *sha != "0000000000000000000000000000000000000000")
            .and_then(|sha| agent_enforcer_core::ids::CommitSha::parse(sha).ok());
        ("git.push", head)
    } else {
        (
            "git.commit",
            agent_enforcer_adapters::git::head_sha(&root).ok(),
        )
    };
    let repository = agent_enforcer_adapters::git::origin_repository(&root)
        .ok()
        .flatten();
    let request = make_request(
        operation.to_string(),
        &agent,
        &args.session,
        None,
        OperationTarget {
            repository,
            head_sha: head,
            ..Default::default()
        },
        args.approval.clone(),
        None,
    );
    request.validate()?;

    let (decision, allowed) =
        with_state_lock(&state.root, || -> Result<(Decision, bool), CliError> {
            let state = load_state(&root, policy_path)?;
            // For a pre-commit hook, inspect what would actually be committed:
            // staged test deletion or gate relaxation is blocked before the
            // commit exists, unless an owner exemption covers it.
            let changes = if args.name == "pre-commit" {
                match agent_enforcer_adapters::git::staged_changes(&root) {
                    Ok(c) => Some(c),
                    Err(e) => {
                        return Err(CliError::general(format!(
                            "cannot inspect staged changes: {e}"
                        )))
                    }
                }
            } else {
                None
            };
            let changed_paths: Vec<String> = changes
                .as_ref()
                .map(|c| c.files.iter().map(|f| f.path.clone()).collect())
                .unwrap_or_default();
            let exemptions = crate::commands::owner_exemptions(&state, &agent, &changed_paths);
            let findings =
                authorize_findings(&state, &request, None, changes.as_ref(), &[], &exemptions);
            let mut decision = decide_with_state(&state, &request, &findings, None)?;
            let approval = crate::commands::decision_approval_token(&state, &request);
            if decision.may_proceed() {
                let consumed = consume_approval(&state, &request)?;
                decision.record_enforcement(EnforcementRecord::allowed(
                    &format!("git-hook:{}", args.name),
                    None,
                ));
                append_decision_audit(
                    &state,
                    &decision,
                    "git-hook",
                    consumed.as_ref().or(approval.as_ref()),
                )?;
                Ok((decision, true))
            } else {
                decision.record_enforcement(EnforcementRecord::blocked(
                    &format!("git-hook:{}", args.name),
                    format!("hook refuses: {}", decision.reason_code),
                ));
                append_decision_audit(&state, &decision, "git-hook", approval.as_ref())?;
                Ok((decision, false))
            }
        })?;

    if allowed {
        Ok(EXIT_OK)
    } else {
        eprintln!(
            "agent-enforcer: git {} blocked [{}] {}",
            args.name,
            decision.reason_code,
            decision
                .reasons
                .iter()
                .map(|r| r.detail.clone())
                .collect::<Vec<_>>()
                .join("; ")
        );
        // A non-zero hook exit aborts git. This is a real block for this path.
        Ok(1)
    }
}

pub fn cmd_install_hooks(
    repo: &Path,
    policy_path: &Option<PathBuf>,
    args: InstallHooksArgs,
) -> Result<i32, CliError> {
    let state = load_state(repo, policy_path)?;
    install_hooks(&state, &args.agent, &args.session, args.force)?;
    println!(
        "{}",
        serde_json::json!({"installed": ["pre-commit", "pre-push"], "agent": args.agent, "session": args.session})
    );
    Ok(EXIT_OK)
}

fn shell_safe(value: &str) -> Result<&str, CliError> {
    if value.is_empty()
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '@' | '/'))
    {
        return Err(CliError::usage(format!(
            "value {value:?} is not safe for a hook script (allowed: alnum . _ - : @ /)"
        )));
    }
    Ok(value)
}

pub fn install_hooks(
    state: &RepoState,
    agent: &str,
    session: &str,
    force: bool,
) -> Result<(), CliError> {
    use std::os::unix::fs::PermissionsExt;
    shell_safe(agent)?;
    shell_safe(session)?;
    let hooks_dir = {
        let out = Command::new("git")
            .arg("-C")
            .arg(&state.root)
            .args(["rev-parse", "--git-path", "hooks"])
            .output()
            .map_err(|e| CliError::general(format!("git: {e}")))?;
        if !out.status.success() {
            return Err(CliError::general(
                "not a git repository; cannot install hooks",
            ));
        }
        let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        if p.is_absolute() {
            p
        } else {
            state.root.join(p)
        }
    };
    std::fs::create_dir_all(&hooks_dir)?;
    let exe =
        std::env::current_exe().map_err(|e| CliError::general(format!("current exe: {e}")))?;
    let exe = shell_safe(&exe.to_string_lossy())?.to_string();
    let repo = shell_safe(&state.root.to_string_lossy())?.to_string();
    for name in ["pre-commit", "pre-push"] {
        let path = hooks_dir.join(name);
        if path.exists() {
            let existing = std::fs::read_to_string(&path).unwrap_or_default();
            if !existing.contains("agent-enforcer") && !force {
                return Err(CliError::general(format!(
                    "{} already exists and is not an agent-enforcer hook; use --force to replace it",
                    path.display()
                )));
            }
        }
        let script = format!(
            "#!/bin/sh\n# Installed by agent-enforcer. Exit non-zero blocks git.\nexec {exe} --repo {repo} enforce hook {name} --agent \"${{AGENT_ENFORCER_AGENT:-{agent}}}\" --session \"${{AGENT_ENFORCER_SESSION:-{session}}}\"\n"
        );
        std::fs::write(&path, script)?;
        let mut perms = std::fs::metadata(&path)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms)?;
    }
    Ok(())
}

#[allow(dead_code)]
fn _print(decision: &Decision) {
    let _ = print_decision(decision, Format::Text);
    let _ = monitoring_facts;
}
