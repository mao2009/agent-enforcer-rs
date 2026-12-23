//! Audit subcommands: verify, checkpoint, show, replay.

use std::path::{Path, PathBuf};

use agent_enforcer_audit::checkpoint::Checkpoint;
use agent_enforcer_audit::log::{verify, verify_chain};

use crate::cli::{AuditCommand, CheckpointArgs, Format};
use crate::output::{print_json, CliError, EXIT_AUDIT_INVALID, EXIT_OK};
use crate::state::{with_state_lock, RepoState};

pub fn run(repo: &Path, policy: &Option<PathBuf>, command: AuditCommand) -> Result<i32, CliError> {
    match command {
        AuditCommand::Verify(args) => crate::commands::cmd_verify(repo, policy, args),
        AuditCommand::Checkpoint(args) => checkpoint(repo, policy, args),
        AuditCommand::Show { limit, format } => show(repo, policy, limit, format),
        AuditCommand::Replay => replay(repo, policy),
    }
}

fn checkpoint(
    repo: &Path,
    policy: &Option<PathBuf>,
    args: CheckpointArgs,
) -> Result<i32, CliError> {
    let state = RepoState::load(repo, policy.as_deref())?;
    let key = state.load_owner_key(args.key.as_deref())?;
    let entries = state.audit.entries()?;
    let (seq, hash) = match entries.last() {
        Some(e) => (e.seq, e.entry_hash.clone()),
        None => (0, agent_enforcer_audit::GENESIS_HASH.to_string()),
    };
    let cp = Checkpoint::create(&key, seq, &hash, &state.policy.digest())?;
    with_state_lock(&state.root, || -> Result<(), CliError> {
        state.checkpoints.append(&cp)?;
        Ok(())
    })?;
    print_json(&cp)?;
    Ok(EXIT_OK)
}

fn show(
    repo: &Path,
    policy: &Option<PathBuf>,
    limit: usize,
    format: Format,
) -> Result<i32, CliError> {
    let state = RepoState::load(repo, policy.as_deref())?;
    let entries = state.audit.entries()?;
    let start = entries.len().saturating_sub(limit);
    let slice = &entries[start..];
    match format {
        Format::Json => print_json(&slice)?,
        _ => {
            for e in slice {
                println!(
                    "#{} {} {} {} -> {} [{}] enforcement={:?}",
                    e.seq,
                    e.recorded_at,
                    e.agent_id,
                    e.operation.code,
                    e.decision.outcome,
                    e.decision.reason_code,
                    e.enforcement.status
                );
            }
        }
    }
    Ok(EXIT_OK)
}

fn replay(repo: &Path, policy: &Option<PathBuf>) -> Result<i32, CliError> {
    let state = RepoState::load(repo, policy.as_deref())?;
    let entries = state.audit.entries()?;
    let mut problems = verify_chain(&entries);
    // Replay each entry's deterministic event id.
    for (i, e) in entries.iter().enumerate() {
        let expected = agent_enforcer_audit::entry::event_id(e.seq, e);
        if e.event_id != expected {
            problems.push(agent_enforcer_audit::AuditProblem {
                seq: Some(e.seq),
                line: i + 1,
                code: "AUDIT_EVENT_ID_MISMATCH".into(),
                detail: format!("recorded {} vs recomputed {}", e.event_id, expected),
            });
        }
    }
    let checkpoints = match &state.owner_public {
        Some(owner) => state.checkpoints.latest_verified(owner).ok().flatten(),
        None => None,
    };
    let report = verify(state.audit.path(), checkpoints.as_ref())?;
    problems.extend(report.problems.clone());
    let value = serde_json::json!({
        "schema_version": 1,
        "replayed": entries.len(),
        "ok": problems.is_empty(),
        "last_seq": report.last_seq,
        "last_hash": report.last_hash,
        "checkpoint_seq": report.checkpoint_seq,
        "problems": problems,
        "limitations": "replay proves internal consistency and checkpoint anchoring; it does not prove that a pre-checkpoint prefix was never rewritten"
    });
    print_json(&value)?;
    if value["ok"] == serde_json::Value::Bool(true) {
        Ok(EXIT_OK)
    } else {
        Ok(EXIT_AUDIT_INVALID)
    }
}
