use std::fmt;

use thiserror::Error;

pub type Result<T> = std::result::Result<T, EnforcerError>;

/// Errors carry a stable machine-readable code. Callers (CLI, MCP) map the
/// code to an exit status or JSON-RPC error without parsing messages.
#[derive(Debug, Error)]
pub enum EnforcerError {
    #[error("policy invalid: {0}")]
    PolicyInvalid(String),
    #[error("input invalid: {0}")]
    InputInvalid(String),
    #[error("approval invalid: {0}")]
    ApprovalInvalid(String),
    #[error("audit invalid: {0}")]
    AuditInvalid(String),
    #[error("verification failed: {0}")]
    VerificationFailed(String),
    #[error("state error: {0}")]
    State(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

impl EnforcerError {
    /// Stable error code, part of the machine contract.
    pub fn code(&self) -> &'static str {
        match self {
            EnforcerError::PolicyInvalid(_) => "EF_POLICY_INVALID",
            EnforcerError::InputInvalid(_) => "EF_INPUT_INVALID",
            EnforcerError::ApprovalInvalid(_) => "EF_APPROVAL_INVALID",
            EnforcerError::AuditInvalid(_) => "EF_AUDIT_INVALID",
            EnforcerError::VerificationFailed(_) => "EF_VERIFICATION_FAILED",
            EnforcerError::State(_) => "EF_STATE",
            EnforcerError::Io(_) => "EF_IO",
            EnforcerError::Json(_) => "EF_JSON",
        }
    }
}

/// A stable reason code with a human-readable detail. Reason codes are part of
/// the machine contract and must not be renamed casually.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reason {
    pub code: &'static str,
    pub detail: String,
}

impl Reason {
    pub fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Reason {
            code,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}
