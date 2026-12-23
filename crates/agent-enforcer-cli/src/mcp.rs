//! MCP server over stdio (JSON-RPC 2.0, one message per line).
//!
//! Every tool is read-only: it returns decisions and reports but never blocks a
//! process, writes state or changes a repository. An MCP client that wants to
//! enforce a decision must do so itself and record the outcome; the enforcer
//! never claims MCP enforcement.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use agent_enforcer_core::decision::Decision;
use agent_enforcer_core::evaluator::EvaluatorFacts;
use agent_enforcer_core::operation::OperationRequest;

use crate::cli::McpArgs;
use crate::commands::investigate::{evaluate as investigate_eval, InvestigationInput};
use crate::commands::{authorize_findings, decide_with_state, inspect_value, load_state};
use crate::output::CliError;

pub const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;
pub const SUPPORTED_VERSIONS: &[&str] = &["2024-11-05", "2025-03-26", "2025-06-18"];

pub fn run(repo: &Path, policy: &Option<PathBuf>, _args: McpArgs) -> Result<i32, CliError> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.len() > MAX_LINE_BYTES {
            return Err(CliError::input(format!(
                "MCP line exceeds {MAX_LINE_BYTES} bytes"
            )));
        }
        if line.trim().is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(_) => {
                write_message(&mut stdout, &rpc_error(Value::Null, -32700, "parse error"))?;
                continue;
            }
        };
        let id = req.get("id").cloned();
        let is_notification = id.is_none();
        let response = match req.get("method").and_then(|m| m.as_str()) {
            Some("initialize") => Some(rpc_result(
                id.clone().unwrap_or(Value::Null),
                initialize_result(req.get("params")),
            )),
            Some("notifications/initialized") | Some("notifications/cancelled") => None,
            Some("ping") => Some(rpc_result(id.clone().unwrap_or(Value::Null), json!({}))),
            Some("tools/list") => Some(rpc_result(
                id.clone().unwrap_or(Value::Null),
                json!({"tools": tool_definitions()}),
            )),
            Some("tools/call") => {
                let idv = id.clone().unwrap_or(Value::Null);
                match req.get("params") {
                    Some(params) => Some(rpc_result(idv, call_tool(repo, policy, params))),
                    None => Some(rpc_error(idv, -32602, "missing params")),
                }
            }
            Some(other) => Some(rpc_error(
                id.clone().unwrap_or(Value::Null),
                -32601,
                format!("unknown method {other:?}"),
            )),
            None => Some(rpc_error(
                id.clone().unwrap_or(Value::Null),
                -32600,
                "invalid request: missing method".to_string(),
            )),
        };
        if !is_notification {
            if let Some(resp) = response {
                write_message(&mut stdout, &resp)?;
            }
        }
    }
    Ok(0)
}

fn write_message(out: &mut impl Write, value: &Value) -> Result<(), CliError> {
    serde_json::to_writer(&mut *out, value).map_err(|e| CliError::general(e.to_string()))?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

fn rpc_result(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn rpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message.into()}})
}

fn initialize_result(params: Option<&Value>) -> Value {
    let requested = params
        .and_then(|p| p.get("protocolVersion"))
        .and_then(|v| v.as_str())
        .unwrap_or("2024-11-05");
    let version = if SUPPORTED_VERSIONS.contains(&requested) {
        requested
    } else {
        "2024-11-05"
    };
    json!({
        "protocolVersion": version,
        "capabilities": {"tools": {}},
        "serverInfo": {"name": "agent-enforcer", "version": crate::commands::ENFORCER_VERSION},
    })
}

fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "enforcer_inspect",
            "description": "Show policy, approval, audit and monitoring state. Read-only.",
            "inputSchema": {"type": "object", "additionalProperties": false, "properties": {}}
        }),
        json!({
            "name": "enforcer_authorize",
            "description": "Decide an OperationRequest without executing it. Returns a Decision with enforcement NOT_ATTEMPTED.",
            "inputSchema": {"type": "object", "additionalProperties": false, "required": ["request"], "properties": {
                "request": {"type": "object", "description": "OperationRequest JSON"}
            }}
        }),
        json!({
            "name": "enforcer_explain",
            "description": "Explain a Decision JSON document.",
            "inputSchema": {"type": "object", "additionalProperties": false, "required": ["decision"], "properties": {
                "decision": {"type": "object"}
            }}
        }),
        json!({
            "name": "enforcer_audit_verify",
            "description": "Verify the audit hash chain and optional signed checkpoint.",
            "inputSchema": {"type": "object", "additionalProperties": false, "properties": {
                "checkpoint": {"type": "boolean", "default": false}
            }}
        }),
        json!({
            "name": "enforcer_investigate",
            "description": "Collect observed facts for a change range, run detection and decide. Read-only.",
            "inputSchema": {"type": "object", "additionalProperties": false, "required": ["operation", "agent"], "properties": {
                "operation": {"type": "string"},
                "agent": {"type": "string"},
                "session": {"type": "string"},
                "repository": {"type": "string"},
                "base": {"type": "string"},
                "head": {"type": "string"},
                "evaluator": {"type": "object", "description": "agent-evaluator evaluation JSON"}
            }}
        }),
        json!({
            "name": "enforcer_report",
            "description": "Summary report of audit, approvals and findings. Read-only.",
            "inputSchema": {"type": "object", "additionalProperties": false, "properties": {
                "evaluator": {"type": "object"}
            }}
        }),
        json!({
            "name": "enforcer_capabilities",
            "description": "List policy capabilities and active delegations for an agent. Read-only.",
            "inputSchema": {"type": "object", "additionalProperties": false, "properties": {
                "agent": {"type": "string"}
            }}
        }),
    ]
}

fn check_keys(args: &Value, allowed: &[&str]) -> Result<(), String> {
    let obj = args
        .as_object()
        .ok_or_else(|| "arguments must be an object".to_string())?;
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown argument {key:?}"));
        }
    }
    Ok(())
}

fn call_tool(repo: &Path, policy: &Option<PathBuf>, params: &Value) -> Value {
    let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let result: Result<Value, String> = (|| match name {
        "enforcer_inspect" => {
            check_keys(&args, &[])?;
            let state = load_state(repo, policy).map_err(|e| e.message)?;
            inspect_value(&state).map_err(|e| e.message)
        }
        "enforcer_authorize" => {
            check_keys(&args, &["request"])?;
            let req_value = args
                .get("request")
                .cloned()
                .ok_or_else(|| "request is required".to_string())?;
            let request: OperationRequest = serde_json::from_value(req_value)
                .map_err(|e| format!("invalid OperationRequest: {e}"))?;
            request.validate().map_err(|e| e.to_string())?;
            let state = load_state(repo, policy).map_err(|e| e.message)?;
            let findings = authorize_findings(&state, &request, None, None, &[], &[]);
            let decision =
                decide_with_state(&state, &request, &findings, None).map_err(|e| e.message)?;
            Ok(json!({"decision": decision, "findings": findings,
                "enforcement_note": "MCP returned a decision only; it did not block anything"}))
        }
        "enforcer_explain" => {
            check_keys(&args, &["decision"])?;
            let d: Decision = serde_json::from_value(
                args.get("decision")
                    .cloned()
                    .ok_or_else(|| "decision is required".to_string())?,
            )
            .map_err(|e| format!("invalid Decision: {e}"))?;
            Ok(json!({
                "decision_id": d.decision_id,
                "outcome": d.outcome,
                "reason_code": d.reason_code,
                "reasons": d.reasons,
                "confidence": d.confidence,
                "policy_digest": d.policy_digest,
                "finding_ids": d.finding_ids,
                "approval_required": d.approval_required,
                "enforcement": d.enforcement,
            }))
        }
        "enforcer_audit_verify" => {
            check_keys(&args, &["checkpoint"])?;
            let checkpoint = args
                .get("checkpoint")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let state = load_state(repo, policy).map_err(|e| e.message)?;
            let report = state
                .audit_verification(checkpoint)
                .map_err(|e| e.to_string())?;
            Ok(json!(report))
        }
        "enforcer_investigate" => {
            check_keys(
                &args,
                &[
                    "operation",
                    "agent",
                    "session",
                    "repository",
                    "base",
                    "head",
                    "evaluator",
                ],
            )?;
            let operation = args
                .get("operation")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "operation is required".to_string())?
                .to_string();
            let agent = args
                .get("agent")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "agent is required".to_string())?
                .to_string();
            let evaluator = match args.get("evaluator") {
                Some(v) => {
                    Some(EvaluatorFacts::from_json_str(&v.to_string()).map_err(|e| e.to_string())?)
                }
                None => None,
            };
            let state = load_state(repo, policy).map_err(|e| e.message)?;
            let input = InvestigationInput {
                operation,
                agent,
                session: args
                    .get("session")
                    .and_then(|v| v.as_str())
                    .unwrap_or("mcp")
                    .to_string(),
                repository: args
                    .get("repository")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                base: args
                    .get("base")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                head: args
                    .get("head")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                evaluator,
            };
            let out = investigate_eval(&state, &input).map_err(|e| e.message)?;
            serde_json::to_value(out).map_err(|e| e.to_string())
        }
        "enforcer_report" => {
            check_keys(&args, &["evaluator"])?;
            let evaluator = match args.get("evaluator") {
                Some(v) => {
                    Some(EvaluatorFacts::from_json_str(&v.to_string()).map_err(|e| e.to_string())?)
                }
                None => None,
            };
            let state = load_state(repo, policy).map_err(|e| e.message)?;
            crate::commands::report::build(&state, evaluator.as_ref()).map_err(|e| e.message)
        }
        "enforcer_capabilities" => {
            check_keys(&args, &["agent"])?;
            let agent = args.get("agent").and_then(|v| v.as_str());
            let state = load_state(repo, policy).map_err(|e| e.message)?;
            let caps: Vec<_> = state
                .policy
                .capabilities
                .iter()
                .filter(|c| agent.map(|a| c.agent == a).unwrap_or(true))
                .collect();
            let delegations = match agent {
                Some(a) => state
                    .active_delegations(a, crate::commands::now())
                    .map_err(|e| e.to_string())?,
                None => Vec::new(),
            };
            Ok(json!({"capabilities": caps, "active_delegations": delegations}))
        }
        other => Err(format!("unknown tool {other:?}")),
    })();
    match result {
        Ok(value) => {
            let text = serde_json::to_string_pretty(&value).unwrap_or_default();
            json!({"content": [{"type": "text", "text": text}], "isError": false})
        }
        Err(message) => {
            json!({"content": [{"type": "text", "text": message}], "isError": true})
        }
    }
}
