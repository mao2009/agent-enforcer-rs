//! Report: a reproducible summary of what the enforcer has recorded.
//!
//! The report never upgrades an outcome: a DENY that was not enforced is
//! counted as "not enforced", not as "blocked".

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::json;

use agent_enforcer_core::decision::EnforcementStatus;
use agent_enforcer_core::evaluator::EvaluatorFacts;
use agent_enforcer_core::operation::OperationTarget;

use crate::cli::{Format, ReportArgs};
use crate::commands::{authorize_findings, load_state, make_request};
use crate::output::{print_json, CliError, EXIT_OK};

pub fn run(repo: &Path, policy: &Option<PathBuf>, args: ReportArgs) -> Result<i32, CliError> {
    let state = load_state(repo, policy)?;
    let evaluator = match &args.evaluator {
        Some(p) => {
            let text = crate::state::read_text_regular(p, crate::state::MAX_STATE_FILE_BYTES)?;
            Some(EvaluatorFacts::from_json_str(&text)?)
        }
        None => None,
    };
    let value = build(&state, evaluator.as_ref())?;
    match args.format {
        Format::Json => print_json(&value)?,
        Format::Markdown => println!("{}", to_markdown(&value)),
        Format::Text => println!("{value:#}"),
    }
    Ok(EXIT_OK)
}

pub fn build(
    state: &crate::state::RepoState,
    evaluator: Option<&EvaluatorFacts>,
) -> Result<serde_json::Value, CliError> {
    let owner = state
        .policy
        .agents
        .iter()
        .find(|(_, a)| a.kind == agent_enforcer_core::policy::AgentKind::Owner)
        .map(|(id, _)| id.clone())
        .unwrap_or_else(|| "owner".into());
    let head = agent_enforcer_adapters::git::head_sha(&state.root).ok();
    let request = make_request(
        "report.inspect".into(),
        &owner,
        "report",
        None,
        OperationTarget {
            head_sha: head,
            ..Default::default()
        },
        None,
        None,
    );
    let findings = authorize_findings(state, &request, evaluator, None, &[], &[]);
    let verification = state.audit_verification(false)?;
    let entries = state.audit.entries()?;
    let mut by_outcome: BTreeMap<String, u64> = BTreeMap::new();
    let mut by_enforcement: BTreeMap<String, u64> = BTreeMap::new();
    for e in &entries {
        *by_outcome.entry(e.decision.outcome.clone()).or_default() += 1;
        *by_enforcement
            .entry(format!("{:?}", e.enforcement.status))
            .or_default() += 1;
    }
    let blocked = entries
        .iter()
        .filter(|e| e.enforcement.status == EnforcementStatus::EnforcedBlocked)
        .count();
    let deny_not_enforced = entries
        .iter()
        .filter(|e| {
            e.decision.outcome == "DENY"
                && e.enforcement.status != EnforcementStatus::EnforcedBlocked
        })
        .count();
    let value = json!({
        "schema_version": 1,
        "policy": {
            "version": state.policy.policy_version(),
            "digest": state.policy.digest(),
            "pinned": state.policy_pinned,
        },
        "audit": {
            "ok": verification.ok,
            "entries": verification.entries,
            "last_seq": verification.last_seq,
            "last_hash": verification.last_hash,
            "problems": verification.problems,
            "by_outcome": by_outcome,
            "by_enforcement": by_enforcement,
            "operations_actually_blocked": blocked,
            "denials_not_enforced": deny_not_enforced,
        },
        "approvals": {
            "tokens": state.approvals.tokens().count(),
            "uses": state.approvals.uses().len(),
        },
        "findings": findings,
        "evaluator": evaluator.map(|e| json!({
            "document_digest": e.document_digest,
            "termination": e.termination_status.as_str(),
            "completion_allowed": e.completion_allowed,
            "net_score": e.net_score,
            "evidence_by_state": e.evidence_by_state,
        })),
        "limitations": [
            "The audit chain detects modification, not truncation before the first checkpoint.",
            "A DENY with enforcement NOT_ATTEMPTED did not stop anything.",
            "Operations outside the process proxy and git hooks are DETECTION_ONLY or ADVISORY_ONLY."
        ]
    });
    Ok(value)
}

fn to_markdown(v: &serde_json::Value) -> String {
    let mut s = String::new();
    s.push_str("# agent-enforcer report\n\n");
    s.push_str(&format!(
        "- Policy: `{}`\n- Digest: `{}`\n- Audit OK: `{}`\n- Entries: `{}`\n- Actually blocked: `{}`\n- Denials not enforced: `{}`\n",
        v["policy"]["version"].as_str().unwrap_or(""),
        v["policy"]["digest"].as_str().unwrap_or(""),
        v["audit"]["ok"],
        v["audit"]["entries"],
        v["audit"]["operations_actually_blocked"],
        v["audit"]["denials_not_enforced"],
    ));
    s.push_str("\n## Findings\n\n");
    if let Some(fs) = v["findings"].as_array() {
        for f in fs {
            s.push_str(&format!(
                "- **{}** ({:?}/{:?}): {}\n",
                f["code"].as_str().unwrap_or(""),
                f["confidence"],
                f["disposition"],
                f["detail"].as_str().unwrap_or("")
            ));
        }
    }
    s
}
