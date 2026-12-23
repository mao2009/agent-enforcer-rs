//! Owner approval, delegation and revocation commands.

use std::path::Path;

use agent_enforcer_core::approval::{
    ApprovalKind, ApprovalRevocation, ApprovalToken, DelegatedCapability,
};
use agent_enforcer_core::canonical::sha256_hex;
use agent_enforcer_core::error::EnforcerError;
use agent_enforcer_core::ids::validate_id;
use agent_enforcer_core::operation::OperationRequest;
use agent_enforcer_core::timeutil;

use crate::cli::{ApprovalCommand, ApprovalKindArg, Format, IssueArgs, RevokeArgs};
use crate::output::{print_json, CliError, EXIT_OK};
use crate::state::{append_json_line, read_json_regular, with_state_lock, RepoState};

pub fn run(
    repo: &Path,
    policy: &Option<std::path::PathBuf>,
    command: ApprovalCommand,
) -> Result<i32, CliError> {
    match command {
        ApprovalCommand::Issue(args) => issue(repo, policy, args),
        ApprovalCommand::List { format } => list(repo, policy, format),
        ApprovalCommand::Show { id } => show(repo, policy, &id),
        ApprovalCommand::Revoke(args) => revoke(repo, policy, args),
    }
}

fn random_hex(bytes: usize) -> Result<String, CliError> {
    let mut buf = vec![0u8; bytes];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| {
            use std::io::Read;
            f.read_exact(&mut buf)
        })
        .map_err(|e| CliError::general(format!("cannot read /dev/urandom: {e}")))?;
    Ok(hex::encode(buf))
}

fn issue(
    repo: &Path,
    policy: &Option<std::path::PathBuf>,
    args: IssueArgs,
) -> Result<i32, CliError> {
    let request: OperationRequest = read_json_regular(&args.request)?;
    request.validate()?;
    let state = RepoState::load(repo, policy.as_deref())?;
    let key = state.load_owner_key(args.key.as_deref())?;
    if !state.policy.is_owner_agent(&args.issuer) {
        return Err(CliError::approval(format!(
            "issuer {:?} is not an owner agent",
            args.issuer
        )));
    }
    if args.issuer == request.actor.agent_id {
        return Err(CliError::approval(
            "separation of duties: an agent cannot issue an approval for itself",
        ));
    }
    let ttl = args
        .ttl
        .unwrap_or(state.policy.approvals.default_ttl_seconds);
    if ttl <= 0 || ttl > state.policy.approvals.max_ttl_seconds {
        return Err(CliError::approval(format!(
            "ttl {ttl}s outside the policy window (1..={}s)",
            state.policy.approvals.max_ttl_seconds
        )));
    }
    let issued = timeutil::now();
    let expires = issued + time::Duration::seconds(ttl);
    let nonce = random_hex(16)?;
    let request_digest = request.request_digest()?;
    let approval_id = format!(
        "ap:{}",
        &sha256_hex(format!("{nonce}|{}|{}", request.operation, request_digest).as_bytes())[..16]
    );
    let kind = match args.kind {
        ApprovalKindArg::Approval => ApprovalKind::Approval,
        ApprovalKindArg::Delegation => ApprovalKind::Delegation,
    };
    let delegated = match kind {
        ApprovalKind::Approval => None,
        ApprovalKind::Delegation => {
            let parent = args
                .parent
                .clone()
                .ok_or_else(|| CliError::usage("--parent is required for a delegation"))?;
            let id = args
                .delegated_id
                .clone()
                .ok_or_else(|| CliError::usage("--delegated-id is required for a delegation"))?;
            validate_id("delegated capability id", &id)?;
            let operations: Vec<String> = args
                .operations
                .as_deref()
                .unwrap_or("")
                .split(',')
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().to_string())
                .collect();
            if operations.is_empty() {
                return Err(CliError::usage("--operations is required for a delegation"));
            }
            let paths: Vec<String> = args
                .paths
                .as_deref()
                .unwrap_or("")
                .split(',')
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().to_string())
                .collect();
            Some(DelegatedCapability {
                capability_id: id,
                parent_capability: parent,
                operations,
                repositories: request.target.repository.clone().into_iter().collect(),
                paths,
                not_paths: Vec::new(),
                expires_at: Some(
                    args.expires_at
                        .clone()
                        .unwrap_or_else(|| timeutil::format(expires)),
                ),
                single_use: false,
                max_delegations: 0,
            })
        }
    };

    let mut token = ApprovalToken {
        schema_version: 1,
        kind,
        approval_id,
        issuer_agent: args.issuer.clone(),
        issuer_key_id: key.key_id(),
        subject_agent: request.actor.agent_id.clone(),
        requested_by: request.actor.agent_id.clone(),
        operation: request.operation.clone(),
        target: request.target.clone(),
        request_digest,
        policy_digest: state.policy.digest(),
        head_sha: request.target.head_sha.clone(),
        issued_at: timeutil::format(issued),
        expires_at: timeutil::format(expires),
        single_use: true,
        max_uses: 1,
        nonce,
        delegated_capability: delegated,
        signature: String::new(),
    };
    token.validate_shape()?;
    if token.kind == ApprovalKind::Delegation {
        state
            .approvals
            .check_delegation(&token, &state.policy, issued)
            .map_err(|(code, detail)| CliError::approval(format!("{code}: {detail}")))?;
    }
    token.signature = key.sign_hex(&token.signing_payload());
    let path = state.approvals_path()?;
    with_state_lock(&state.root, || append_json_line(&path, &token))?;
    print_json(&token)?;
    Ok(EXIT_OK)
}

fn list(repo: &Path, policy: &Option<std::path::PathBuf>, format: Format) -> Result<i32, CliError> {
    let state = RepoState::load(repo, policy.as_deref())?;
    let rows: Vec<serde_json::Value> = state
        .approvals
        .tokens()
        .map(|t| {
            serde_json::json!({
                "approval_id": t.approval_id,
                "kind": t.kind,
                "issuer_agent": t.issuer_agent,
                "subject_agent": t.subject_agent,
                "operation": t.operation,
                "head_sha": t.head_sha,
                "expires_at": t.expires_at,
                "uses": state.approvals.uses_for(&t.approval_id),
                "max_uses": t.max_uses,
            })
        })
        .collect();
    match format {
        Format::Json => print_json(&rows)?,
        _ => {
            for r in &rows {
                println!("{r}");
            }
        }
    }
    Ok(EXIT_OK)
}

fn show(repo: &Path, policy: &Option<std::path::PathBuf>, id: &str) -> Result<i32, CliError> {
    let state = RepoState::load(repo, policy.as_deref())?;
    let t = state
        .approvals
        .token(id)
        .ok_or_else(|| CliError::approval(format!("approval {id:?} not found")))?;
    print_json(t)?;
    Ok(EXIT_OK)
}

fn revoke(
    repo: &Path,
    policy: &Option<std::path::PathBuf>,
    args: RevokeArgs,
) -> Result<i32, CliError> {
    let state = RepoState::load(repo, policy.as_deref())?;
    if state.approvals.token(&args.id).is_none() {
        return Err(CliError::approval(format!(
            "approval {:?} not found",
            args.id
        )));
    }
    if !state.policy.is_owner_agent(&args.issuer) {
        return Err(CliError::approval(format!(
            "issuer {:?} is not an owner agent",
            args.issuer
        )));
    }
    let key = state.load_owner_key(args.key.as_deref())?;
    let mut rev = ApprovalRevocation {
        schema_version: 1,
        approval_id: args.id,
        revoked_at: timeutil::now_rfc3339(),
        revoked_by_agent: args.issuer,
        issuer_key_id: key.key_id(),
        reason: args.reason,
        signature: String::new(),
    };
    rev.signature = key.sign_hex(&rev.signing_payload());
    let path = state.revocations_path()?;
    with_state_lock(&state.root, || append_json_line(&path, &rev))?;
    println!(
        "{}",
        serde_json::json!({"revoked": true, "approval_id": rev.approval_id})
    );
    Ok(EXIT_OK)
}

#[allow(dead_code)]
fn _typecheck(e: EnforcerError) -> EnforcerError {
    e
}
