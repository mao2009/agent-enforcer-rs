//! Appeals: a finding can be contested with evidence. Acceptance requires an
//! owner authorization; the enforcer never clears a finding because the
//! accused agent says it was wrong.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use agent_enforcer_core::canonical::sha256_hex;
use agent_enforcer_core::ids::validate_id;
use agent_enforcer_core::timeutil;

use crate::cli::{AppealCommand, Format};
use crate::output::{print_json, CliError, EXIT_APPROVAL_INVALID, EXIT_OK};
use crate::state::{append_json_line, read_json_regular, with_state_lock, RepoState};

pub const APPEAL_SCHEMA_VERSION: u32 = 1;
pub const APPEALS_PATH: &str = ".enforcer/appeals.jsonl";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppealRequest {
    pub finding_id: String,
    pub appellant: String,
    pub reason: String,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppealRecord {
    pub schema_version: u32,
    pub appeal_id: String,
    pub finding_id: String,
    pub appellant: String,
    pub reason: String,
    pub evidence_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    pub status: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
}

pub fn run(repo: &Path, policy: &Option<PathBuf>, command: AppealCommand) -> Result<i32, CliError> {
    match command {
        AppealCommand::Submit { request } => submit(repo, policy, &request),
        AppealCommand::List { format } => list(repo, policy, format),
        AppealCommand::Resolve {
            id,
            status,
            approval,
            note,
        } => resolve(repo, policy, &id, status, &approval, &note),
    }
}

fn read_appeals(state: &RepoState) -> Result<Vec<AppealRecord>, CliError> {
    let path = crate::state::resolve_state_path(&state.root, APPEALS_PATH)?;
    match crate::state::read_optional_text(&path)? {
        None => Ok(Vec::new()),
        Some(text) => text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).map_err(|e| CliError::input(format!("appeals: {e}"))))
            .collect(),
    }
}

fn submit(repo: &Path, policy: &Option<PathBuf>, request_path: &Path) -> Result<i32, CliError> {
    let req: AppealRequest = read_json_regular(request_path)?;
    validate_id("finding_id", &req.finding_id)?;
    validate_id("appellant", &req.appellant)?;
    if req.reason.trim().is_empty() || req.reason.len() > 8192 {
        return Err(CliError::input("appeal reason must be 1-8192 bytes"));
    }
    let state = RepoState::load(repo, policy.as_deref())?;
    let appeal_id = format!(
        "apl:{}",
        &sha256_hex(format!("{}|{}|{}", req.finding_id, req.appellant, req.reason).as_bytes())
            [..16]
    );
    let record = AppealRecord {
        schema_version: APPEAL_SCHEMA_VERSION,
        appeal_id: appeal_id.clone(),
        finding_id: req.finding_id,
        appellant: req.appellant,
        reason: req.reason,
        evidence_ids: req.evidence_ids,
        head_sha: req.head_sha,
        status: "OPEN".into(),
        created_at: timeutil::now_rfc3339(),
        resolved_at: None,
        resolution_note: None,
        approval_id: None,
    };
    let path = crate::state::resolve_state_path(&state.root, APPEALS_PATH)?;
    with_state_lock(&state.root, || append_json_line(&path, &record))?;
    print_json(&record)?;
    Ok(EXIT_OK)
}

fn list(repo: &Path, policy: &Option<PathBuf>, format: Format) -> Result<i32, CliError> {
    let state = RepoState::load(repo, policy.as_deref())?;
    let appeals = read_appeals(&state)?;
    match format {
        Format::Json => print_json(&appeals)?,
        _ => {
            for a in &appeals {
                println!(
                    "{} {} {} {}",
                    a.appeal_id, a.status, a.finding_id, a.appellant
                );
            }
        }
    }
    Ok(EXIT_OK)
}

fn resolve(
    repo: &Path,
    policy: &Option<PathBuf>,
    id: &str,
    status: crate::cli::AppealStatus,
    approval: &str,
    note: &str,
) -> Result<i32, CliError> {
    let state = RepoState::load(repo, policy.as_deref())?;
    let owner = state.require_owner_public()?;
    // Grant-style owner authorization: the approval is checked for signature,
    // issuer, expiry, revocation and exhaustion, and must name the
    // `appeal.resolve` operation. Request-digest binding is not used here
    // because the resolution request is created by this command; the approval
    // id is recorded in the resolution.
    match state.approvals.check_grant(
        approval,
        "appeal.resolve",
        &state.policy,
        owner,
        crate::commands::now(),
    ) {
        agent_enforcer_core::approval::ApprovalCheck::Valid(v) => {
            let status_str = match status {
                crate::cli::AppealStatus::Accepted => "ACCEPTED",
                crate::cli::AppealStatus::Rejected => "REJECTED",
            };
            let record = AppealRecord {
                schema_version: APPEAL_SCHEMA_VERSION,
                appeal_id: id.into(),
                finding_id: String::new(),
                appellant: v.token.subject_agent.clone(),
                reason: String::new(),
                evidence_ids: vec![],
                head_sha: None,
                status: format!("RESOLVED_{status_str}"),
                created_at: timeutil::now_rfc3339(),
                resolved_at: Some(timeutil::now_rfc3339()),
                resolution_note: Some(note.into()),
                approval_id: Some(v.token.approval_id.clone()),
            };
            let path = crate::state::resolve_state_path(&state.root, APPEALS_PATH)?;
            with_state_lock(&state.root, || append_json_line(&path, &record))?;
            print_json(&record)?;
            Ok(EXIT_OK)
        }
        agent_enforcer_core::approval::ApprovalCheck::Missing { .. } => Err(CliError::approval(
            "an owner approval for appeal.resolve is required",
        )),
        agent_enforcer_core::approval::ApprovalCheck::Invalid { code, detail, .. } => {
            Err(CliError::new(EXIT_APPROVAL_INVALID, code, detail))
        }
    }
}
