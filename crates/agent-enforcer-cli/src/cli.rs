use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(
    name = "agent-enforcer",
    version,
    about = "Deterministic enforcement, authorization and evidence integrity for AI development agents"
)]
pub struct Cli {
    /// Repository root. All state paths are relative to it.
    #[arg(long, global = true, default_value = ".")]
    pub repo: PathBuf,
    /// Policy file (default: <repo>/.enforcer/policy.toml).
    #[arg(long, global = true)]
    pub policy: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Create .enforcer state, an owner key and a starter policy.
    Init(InitArgs),
    /// Policy inspection and validation.
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    /// Show the current enforcement state.
    Inspect(InspectArgs),
    /// Decide an operation without executing it.
    Authorize(AuthorizeArgs),
    /// Enforcement points: process proxy, git hooks.
    Enforce {
        #[command(subcommand)]
        command: EnforceCommand,
    },
    /// Audit log operations.
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Verify audit chain, checkpoints and policy pin.
    Verify(VerifyArgs),
    /// Explain a decision or a request.
    Explain(ExplainArgs),
    /// Gather findings for a change range and decide.
    Investigate(InvestigateArgs),
    /// Appeals against findings.
    Appeal {
        #[command(subcommand)]
        command: AppealCommand,
    },
    /// Summary report of audit and decisions.
    Report(ReportArgs),
    /// Owner approvals and delegations.
    Approval {
        #[command(subcommand)]
        command: ApprovalCommand,
    },
    /// Owner key management.
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
    /// Run the MCP server over stdio.
    Mcp(McpArgs),
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Overwrite an existing policy (never the key).
    #[arg(long)]
    pub force: bool,
    /// Install git hooks that call the enforcer.
    #[arg(long)]
    pub install_hooks: bool,
    /// Agent identity recorded in installed hooks.
    #[arg(long, default_value = "supervisor")]
    pub agent: String,
    /// Session identity recorded in installed hooks.
    #[arg(long, default_value = "session")]
    pub session: String,
}

#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// Parse and validate a policy.
    Validate { file: Option<PathBuf> },
    /// Print the canonical policy digest.
    Digest { file: Option<PathBuf> },
    /// Print the effective policy as JSON.
    Show { file: Option<PathBuf> },
    /// Atomically record the current policy digest as the trusted pin.
    Pin,
}

#[derive(Debug, Args)]
pub struct InspectArgs {
    #[arg(long, value_enum, default_value = "json")]
    pub format: Format,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum Format {
    Json,
    Text,
    Markdown,
}

#[derive(Debug, Args)]
pub struct AuthorizeArgs {
    /// Full OperationRequest JSON. Mutually exclusive with --operation.
    #[arg(long, conflicts_with = "operation")]
    pub request: Option<PathBuf>,
    #[arg(long)]
    pub operation: Option<String>,
    #[arg(long)]
    pub agent: Option<String>,
    #[arg(long, default_value = "session")]
    pub session: String,
    #[arg(long)]
    pub task: Option<String>,
    #[arg(long)]
    pub repository: Option<String>,
    #[arg(long = "path")]
    pub paths: Vec<String>,
    #[arg(long)]
    pub head: Option<String>,
    #[arg(long)]
    pub branch: Option<String>,
    #[arg(long)]
    pub approval: Option<String>,
    #[arg(long)]
    pub nonce: Option<String>,
    /// argv of the operation, for command-backed operations.
    #[arg(long = "arg")]
    pub command: Vec<String>,
    #[arg(long, value_enum, default_value = "json")]
    pub format: Format,
    /// Append an audit entry for this authorization decision.
    #[arg(long)]
    pub audit: bool,
}

#[derive(Debug, Subcommand)]
pub enum EnforceCommand {
    /// Run a command only if the decision permits it.
    Exec(ExecArgs),
    /// Entry point for git hooks.
    Hook(HookArgs),
    /// Install git hooks.
    InstallHooks(InstallHooksArgs),
}

#[derive(Debug, Args)]
pub struct ExecArgs {
    #[arg(long)]
    pub agent: String,
    #[arg(long, default_value = "session")]
    pub session: String,
    #[arg(long)]
    pub task: Option<String>,
    #[arg(long)]
    pub approval: Option<String>,
    #[arg(long)]
    pub nonce: Option<String>,
    /// Execute even if a decision would block, recording OBSERVED_ONLY.
    /// Only valid when the policy is in advisory mode.
    #[arg(long)]
    pub advisory: bool,
    /// Command and arguments. Use `--` before the command.
    #[arg(last = true, required = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
pub struct HookArgs {
    /// pre-commit or pre-push.
    pub name: String,
    #[arg(long, env = "AGENT_ENFORCER_AGENT")]
    pub agent: Option<String>,
    #[arg(long, env = "AGENT_ENFORCER_SESSION", default_value = "hook")]
    pub session: String,
    #[arg(long)]
    pub approval: Option<String>,
}

#[derive(Debug, Args)]
pub struct InstallHooksArgs {
    #[arg(long, default_value = "supervisor")]
    pub agent: String,
    #[arg(long, default_value = "session")]
    pub session: String,
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Subcommand)]
pub enum AuditCommand {
    /// Verify chain, entries and checkpoint.
    Verify(VerifyArgs),
    /// Record a signed checkpoint at the current log head.
    Checkpoint(CheckpointArgs),
    /// Print recent entries.
    Show {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long, value_enum, default_value = "json")]
        format: Format,
    },
    /// Replay the chain and decision fingerprints.
    Replay,
}

#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// Require a signed checkpoint and verify against it.
    #[arg(long)]
    pub checkpoint: bool,
    #[arg(long, value_enum, default_value = "json")]
    pub format: Format,
}

#[derive(Debug, Args)]
pub struct CheckpointArgs {
    /// Owner private key file (default: policy audit.owner_key_path).
    #[arg(long)]
    pub key: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct ExplainArgs {
    /// Decision JSON produced by authorize.
    #[arg(long)]
    pub decision: Option<PathBuf>,
    /// Operation request JSON.
    #[arg(long)]
    pub request: Option<PathBuf>,
    #[arg(long, value_enum, default_value = "text")]
    pub format: Format,
}

#[derive(Debug, Args)]
pub struct InvestigateArgs {
    #[arg(long)]
    pub operation: String,
    #[arg(long)]
    pub agent: String,
    #[arg(long, default_value = "session")]
    pub session: String,
    #[arg(long)]
    pub repository: Option<String>,
    /// Base commit for the observed diff.
    #[arg(long)]
    pub base: Option<String>,
    /// Head commit (default: git HEAD).
    #[arg(long)]
    pub head: Option<String>,
    /// agent-evaluator evaluation JSON.
    #[arg(long)]
    pub evaluator: Option<PathBuf>,
    #[arg(long, value_enum, default_value = "json")]
    pub format: Format,
}

#[derive(Debug, Subcommand)]
pub enum AppealCommand {
    /// File an appeal with evidence.
    Submit {
        /// JSON: {finding_id, appellant, reason, evidence_ids, head_sha?}
        #[arg(long)]
        request: PathBuf,
    },
    /// List appeals.
    List {
        #[arg(long, value_enum, default_value = "json")]
        format: Format,
    },
    /// Resolve an appeal. Requires a valid owner approval.
    Resolve {
        #[arg(long)]
        id: String,
        #[arg(long, value_enum)]
        status: AppealStatus,
        #[arg(long)]
        approval: String,
        #[arg(long, default_value = "")]
        note: String,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum AppealStatus {
    Accepted,
    Rejected,
}

#[derive(Debug, Args)]
pub struct ReportArgs {
    #[arg(long, value_enum, default_value = "json")]
    pub format: Format,
    #[arg(long)]
    pub evaluator: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum ApprovalCommand {
    /// Issue a signed approval or delegation for an exact request.
    Issue(IssueArgs),
    /// List approvals.
    List {
        #[arg(long, value_enum, default_value = "json")]
        format: Format,
    },
    /// Show one approval.
    Show { id: String },
    /// Revoke an approval (append-only, signed).
    Revoke(RevokeArgs),
}

#[derive(Debug, Args)]
pub struct RevokeArgs {
    pub id: String,
    /// Owner agent identity performing the revocation.
    #[arg(long)]
    pub issuer: String,
    #[arg(long, default_value = "")]
    pub reason: String,
    #[arg(long)]
    pub key: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct IssueArgs {
    /// OperationRequest JSON to approve.
    #[arg(long)]
    pub request: PathBuf,
    /// Agent identity of the owner issuing the token.
    #[arg(long)]
    pub issuer: String,
    #[arg(long, value_enum, default_value = "approval")]
    pub kind: ApprovalKindArg,
    /// Lifetime in seconds (default policy approvals.default_ttl_seconds).
    #[arg(long)]
    pub ttl: Option<i64>,
    #[arg(long)]
    pub key: Option<PathBuf>,
    /// Delegated capability id (delegation only).
    #[arg(long)]
    pub delegated_id: Option<String>,
    /// Parent capability id (delegation only).
    #[arg(long)]
    pub parent: Option<String>,
    /// Delegated operations, comma separated (delegation only).
    #[arg(long)]
    pub operations: Option<String>,
    /// Delegated path globs, comma separated (delegation only).
    #[arg(long)]
    pub paths: Option<String>,
    #[arg(long)]
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum ApprovalKindArg {
    Approval,
    Delegation,
}

#[derive(Debug, Subcommand)]
pub enum KeyCommand {
    /// Generate an owner keypair.
    Generate {
        #[arg(long)]
        force: bool,
    },
    /// Show the owner public key and fingerprint.
    Show,
}

#[derive(Debug, Args)]
pub struct McpArgs {
    /// Reject tools that mutate state.
    #[arg(long, default_value_t = false)]
    pub read_only: bool,
}
