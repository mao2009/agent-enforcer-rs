//! Investigation: gather observed facts for a change range, run detection,
//! and ask the engine. Investigating never executes the operation.

use std::path::{Path, PathBuf};

use serde::Serialize;

use agent_enforcer_adapters::git;
use agent_enforcer_core::decision::Decision;
use agent_enforcer_core::detection::{
    ChangeSet, Exemption, ExemptionKind, ExemptionSource, Finding,
};
use agent_enforcer_core::evaluator::EvaluatorFacts;
use agent_enforcer_core::ids::CommitSha;
use agent_enforcer_core::operation::OperationTarget;

use crate::cli::{Format, InvestigateArgs};
use crate::commands::{
    authorize_findings, decide_with_state, load_state, make_request, print_decision,
};
use crate::output::{decision_exit, print_json, CliError};

#[derive(Debug, Clone)]
pub struct InvestigationInput {
    pub operation: String,
    pub agent: String,
    pub session: String,
    pub repository: Option<String>,
    pub base: Option<String>,
    pub head: Option<String>,
    pub evaluator: Option<EvaluatorFacts>,
}

#[derive(Debug, Serialize)]
pub struct InvestigationOutput {
    pub schema_version: u32,
    pub request: agent_enforcer_core::operation::OperationRequest,
    pub findings: Vec<Finding>,
    pub decision: Decision,
    pub changes: Option<ChangeSet>,
    pub evaluator: Option<serde_json::Value>,
    pub exemptions: Vec<Exemption>,
}

pub fn evaluate(
    state: &crate::state::RepoState,
    input: &InvestigationInput,
) -> Result<InvestigationOutput, CliError> {
    let head = match &input.head {
        Some(h) => Some(CommitSha::parse(h.clone())?),
        None => git::head_sha(&state.root).ok(),
    };
    let base = match &input.base {
        Some(b) => Some(CommitSha::parse(b.clone())?),
        None => None,
    };
    let changes = match (&base, &head, git::is_git_repo(&state.root)) {
        (Some(b), Some(h), true) => Some(git::changed_files(&state.root, b, h)?),
        _ => None,
    };
    let repository = input
        .repository
        .clone()
        .or_else(|| changes.as_ref().and_then(|c| c.repository.clone()))
        .or_else(|| git::origin_repository(&state.root).ok().flatten());
    let paths: Vec<String> = changes
        .as_ref()
        .map(|c| c.files.iter().map(|f| f.path.clone()).collect())
        .unwrap_or_default();
    let request = make_request(
        input.operation.clone(),
        &input.agent,
        &input.session,
        None,
        OperationTarget {
            repository,
            paths,
            head_sha: head.clone(),
            base_sha: base.clone(),
            branch: None,
            command: Vec::new(),
            url: None,
        },
        None,
        None,
    );
    request.validate()?;

    let mut exemptions = Vec::new();
    if let Some(ev) = &input.evaluator {
        if ev.partial_checkpoint {
            exemptions.push(Exemption {
                id: format!("ex:capacity:{}", ev.document_digest),
                kind: ExemptionKind::SessionCapacity,
                source: ExemptionSource::EvaluatorEvidence,
                evidence_ids: vec![ev.document_digest.to_string()],
                note: "evaluator reports a partial checkpoint".into(),
            });
            exemptions.push(Exemption {
                id: format!("ex:checkpoint:{}", ev.document_digest),
                kind: ExemptionKind::Checkpoint,
                source: ExemptionSource::EvaluatorEvidence,
                evidence_ids: vec![ev.document_digest.to_string()],
                note: "evaluator reports a checkpoint".into(),
            });
        }
    }

    let findings = authorize_findings(
        state,
        &request,
        input.evaluator.as_ref(),
        changes.as_ref(),
        &[],
        &exemptions,
    );
    let decision = decide_with_state(state, &request, &findings, input.evaluator.as_ref())?;
    Ok(InvestigationOutput {
        schema_version: 1,
        request,
        findings,
        decision,
        changes,
        evaluator: input.evaluator.as_ref().map(|e| {
            serde_json::json!({
                "view": e.view(None, None),
                "document_digest": e.document_digest,
                "mission_id": e.mission_id,
                "evaluator_version": e.evaluator_version,
                "confidence_level": e.confidence_level,
            })
        }),
        exemptions,
    })
}

pub fn run(repo: &Path, policy: &Option<PathBuf>, args: InvestigateArgs) -> Result<i32, CliError> {
    let state = load_state(repo, policy)?;
    let evaluator = match &args.evaluator {
        Some(p) => {
            let text = crate::state::read_text_regular(p, crate::state::MAX_STATE_FILE_BYTES)?;
            Some(EvaluatorFacts::from_json_str(&text)?)
        }
        None => None,
    };
    let input = InvestigationInput {
        operation: args.operation,
        agent: args.agent,
        session: args.session,
        repository: args.repository,
        base: args.base,
        head: args.head,
        evaluator,
    };
    let out = evaluate(&state, &input)?;
    match args.format {
        Format::Json => print_json(&out)?,
        _ => {
            for f in &out.findings {
                println!(
                    "[{:?}/{:?}/{:?}] {}: {}",
                    f.severity,
                    f.confidence,
                    f.disposition,
                    f.code.as_str(),
                    f.detail
                );
            }
            print_decision(&out.decision, Format::Text)?;
        }
    }
    Ok(decision_exit(out.decision.outcome))
}
