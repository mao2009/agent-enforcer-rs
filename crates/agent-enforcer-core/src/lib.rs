//! Core domain, policy, capability, approval and decision engine for
//! agent-enforcer.
//!
//! The crate is deliberately free of process execution and filesystem
//! enforcement. It decides; it does not claim to have enforced anything.
//! Actual enforcement is recorded separately by the enforcement point (the
//! CLI process proxy, a git hook, a CI job or an MCP client).

pub mod approval;
pub mod canonical;
pub mod capability;
pub mod decision;
pub mod detection;
pub mod engine;
pub mod error;
pub mod evaluator;
pub mod ids;
pub mod operation;
pub mod path;
pub mod policy;
pub mod timeutil;

pub use error::{EnforcerError, Result};
