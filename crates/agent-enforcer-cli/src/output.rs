//! Stable exit-code and output contract for the CLI.

use serde::Serialize;

use agent_enforcer_core::decision::DecisionKind;
use agent_enforcer_core::error::EnforcerError;

pub const EXIT_OK: i32 = 0;
pub const EXIT_GENERAL: i32 = 1;
pub const EXIT_USAGE: i32 = 2;
pub const EXIT_POLICY_INVALID: i32 = 3;
pub const EXIT_INPUT_INVALID: i32 = 4;
pub const EXIT_AUDIT_INVALID: i32 = 5;
pub const EXIT_APPROVAL_INVALID: i32 = 6;
#[allow(dead_code)]
pub const EXIT_ENFORCEMENT_FAILED: i32 = 7;
pub const EXIT_DENY: i32 = 10;
pub const EXIT_REQUIRE_APPROVAL: i32 = 11;
pub const EXIT_QUARANTINE: i32 = 12;
pub const EXIT_ESCALATE: i32 = 13;
pub const EXIT_INVESTIGATE: i32 = 14;
/// Reserved for the process proxy: the child was not executed.
pub const EXIT_COMMAND_BLOCKED: i32 = 126;
#[allow(dead_code)]
pub const EXIT_COMMAND_NOT_FOUND: i32 = 127;

#[derive(Debug)]
pub struct CliError {
    pub exit: i32,
    pub code: &'static str,
    pub message: String,
}

impl CliError {
    pub fn new(exit: i32, code: &'static str, message: impl Into<String>) -> Self {
        CliError {
            exit,
            code,
            message: message.into(),
        }
    }

    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(EXIT_USAGE, "USAGE", message)
    }

    pub fn input(message: impl Into<String>) -> Self {
        Self::new(EXIT_INPUT_INVALID, "INPUT_INVALID", message)
    }

    #[allow(dead_code)]
    pub fn policy(message: impl Into<String>) -> Self {
        Self::new(EXIT_POLICY_INVALID, "POLICY_INVALID", message)
    }

    pub fn approval(message: impl Into<String>) -> Self {
        Self::new(EXIT_APPROVAL_INVALID, "APPROVAL_INVALID", message)
    }

    #[allow(dead_code)]
    pub fn audit(message: impl Into<String>) -> Self {
        Self::new(EXIT_AUDIT_INVALID, "AUDIT_INVALID", message)
    }

    pub fn general(message: impl Into<String>) -> Self {
        Self::new(EXIT_GENERAL, "GENERAL_ERROR", message)
    }
}

impl From<EnforcerError> for CliError {
    fn from(e: EnforcerError) -> Self {
        let exit = match &e {
            EnforcerError::PolicyInvalid(_) => EXIT_POLICY_INVALID,
            EnforcerError::InputInvalid(_) | EnforcerError::Json(_) => EXIT_INPUT_INVALID,
            EnforcerError::ApprovalInvalid(_) => EXIT_APPROVAL_INVALID,
            EnforcerError::AuditInvalid(_) => EXIT_AUDIT_INVALID,
            EnforcerError::VerificationFailed(_) => EXIT_AUDIT_INVALID,
            EnforcerError::State(_) | EnforcerError::Io(_) => EXIT_GENERAL,
        };
        CliError::new(exit, e.code(), e.to_string())
    }
}

impl From<std::io::Error> for CliError {
    fn from(e: std::io::Error) -> Self {
        CliError::new(EXIT_GENERAL, "IO", e.to_string())
    }
}

pub fn decision_exit(kind: DecisionKind) -> i32 {
    match kind {
        DecisionKind::Allow => EXIT_OK,
        DecisionKind::Deny => EXIT_DENY,
        DecisionKind::RequireApproval => EXIT_REQUIRE_APPROVAL,
        DecisionKind::Quarantine => EXIT_QUARANTINE,
        DecisionKind::Escalate => EXIT_ESCALATE,
        DecisionKind::Investigate => EXIT_INVESTIGATE,
    }
}

pub fn print_json<T: Serialize>(value: &T) -> Result<(), CliError> {
    let s = serde_json::to_string_pretty(value)
        .map_err(|e| CliError::general(format!("cannot serialize output: {e}")))?;
    println!("{s}");
    Ok(())
}
