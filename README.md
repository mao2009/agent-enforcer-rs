# agent-enforcer-rs

Deterministic enforcement, authorization and evidence integrity for autonomous
AI development agents.

`agent-enforcer` is the **police mechanism** of an agent workflow. Where
[`agent-evaluator-rs`](https://github.com/mao2009/agent-evaluator-rs) scores
behaviour, gates completion and recommends the next task, the enforcer decides
whether an operation is permitted, refuses it at a real enforcement point,
serves one-time owner approvals, preserves evidence in an append-only audit
log, and audits the evaluator itself.

Core idea: **probabilistic behaviour is controlled by deterministic
enforcement**. Agent goodwill, self-reporting and prompt compliance are not
trusted.

- Rust, Linux first, MIT
- CLI, library and a read-only MCP server
- Policy as code (TOML), deny by default for protected operations
- Owner-signed, target-bound, expiring, single-use approvals
- Append-only hash-chained audit log with signed checkpoints
- Vendor-neutral and agent-framework-neutral: the contract is JSON/JSONL + TOML

## What is actually enforced

The enforcer never claims more than it can do. Every decision carries an
`enforcement` record, and only an enforcement point may set it.

| Path | Power | Status |
| --- | --- | --- |
| `agent-enforcer enforce exec -- <cmd>` | Refuses to start the child when the decision is not ALLOW | **ENFORCED** for commands run through it |
| Installed git `pre-commit` / `pre-push` hooks | Non-zero hook exit aborts the git operation | **ENFORCED** for git runs that execute hooks (`--no-verify` bypasses them) |
| `agent-enforcer authorize` / MCP tools | Returns a decision only | `NOT_ATTEMPTED` (never reported as blocked) |
| A shell, editor or network client the agent runs directly | Nothing | **DETECTION_ONLY / ADVISORY_ONLY** unless an external mechanism (OS sandbox, GitHub ruleset, CI, separate account) enforces it |
| GitHub API / `gh` run directly | Nothing | **DETECTION_ONLY**; use GitHub rulesets and credential separation for real enforcement |

A `DENY` with `enforcement.status = NOT_ATTEMPTED` did not stop anything. The
report counts those as "denials not enforced", never as blocked.

## Install

Requires Rust 1.89+.

```sh
cargo build --release -p agent-enforcer-cli
./target/release/agent-enforcer --version
# or
cargo install --path crates/agent-enforcer-cli
```

## Quick start

```sh
cd /path/to/repository
agent-enforcer init --install-hooks

# Decide without executing
agent-enforcer authorize --operation git.push --agent supervisor

# Really enforce a command (the child is not started on a non-ALLOW)
agent-enforcer enforce exec --agent worker -- rm -rf tests/gate.rs

# Owner issues a one-time approval for an exact request
agent-enforcer approval issue --request request.json --issuer owner

# Verify the evidence log
agent-enforcer audit verify
agent-enforcer audit checkpoint   # signed checkpoint at the current head
agent-enforcer verify --checkpoint
```

`init` creates `.enforcer/policy.toml`, an owner key pair
(`.enforcer/keys/`, mode 0600), the policy pin and optional git hooks. Keys are
git-ignored by `.enforcer/.gitignore`.

## Concepts

- **Policy** (`[policy]`): the trust root. Data only, unknown fields rejected.
- **Capability**: a deny-by-default grant to one agent for named operations,
  repositories and path globs, optionally expiring, HEAD-pinned or requiring an
  approval.
- **Approval**: an ed25519-signed token from an Owner for a specific agent,
  operation, target and request digest, bound to the current policy and HEAD,
  with an expiry and a single-use consumption ledger. An agent can never approve
  itself.
- **Decision**: `ALLOW`, `DENY`, `REQUIRE_APPROVAL`, `QUARANTINE`, `ESCALATE` or
  `INVESTIGATE`. Only `ALLOW` permits an operation.
- **Enforcement record**: what the enforcement point actually did
  (`ENFORCED_BLOCKED`, `ALLOWED_TO_PROCEED`, `ATTEMPTED_FAILED`,
  `OBSERVED_ONLY`, `NOT_ATTEMPTED`).
- **Finding**: a violation, integrity problem or progress concern with an
  explicit confidence. A suspected pattern never becomes a confirmed violation.
- **Checkpoint**: an owner-signed commitment to the audit head, verifiable from
  a separate trust domain.

## CLI

```
agent-enforcer init
agent-enforcer policy validate|digest|show|pin
agent-enforcer inspect
agent-enforcer authorize
agent-enforcer enforce exec|hook|install-hooks
agent-enforcer audit verify|checkpoint|show|replay
agent-enforcer verify
agent-enforcer explain
agent-enforcer investigate
agent-enforcer appeal submit|list|resolve
agent-enforcer report
agent-enforcer approval issue|list|show|revoke
agent-enforcer key generate|show
agent-enforcer mcp
```

Exit codes are a stable contract: `0` ALLOW/OK, `10` DENY, `11`
REQUIRE_APPROVAL, `12` QUARANTINE, `13` ESCALATE, `14` INVESTIGATE, `2` usage,
`3` policy invalid, `4` input invalid, `5` audit verification failed, `6`
approval invalid, `126` command blocked by the process proxy. See
[docs/decision-spec.md](docs/decision-spec.md).

## MCP

`agent-enforcer mcp` speaks JSON-RPC 2.0 over stdio (one message per line) and
exposes read-only tools: `enforcer_inspect`, `enforcer_authorize`,
`enforcer_explain`, `enforcer_audit_verify`, `enforcer_investigate`,
`enforcer_report`, `enforcer_capabilities`. MCP returns decisions; it cannot
block an external process. See [docs/mcp.md](docs/mcp.md).

## Workspace

| Crate | Responsibility |
| --- | --- |
| `agent-enforcer-core` | Domain types, policy, capabilities, approvals, detection, decision engine |
| `agent-enforcer-audit` | Append-only hash-chained log, signed checkpoints, verification |
| `agent-enforcer-adapters` | Read-only git inspection, command classification |
| `agent-enforcer-cli` | CLI, process proxy, git hooks, MCP server |

Decision logic lives only in the core; CLI and MCP call the same functions.

## Honest limits

The enforcer cannot sandbox an agent, cannot stop a direct shell it never sees,
and cannot protect an owner key stored on a filesystem the agent can read. Git
hooks are bypassable with `--no-verify`; the hash chain detects modification but
not truncation before the first checkpoint. Full list:
[docs/limitations.md](docs/limitations.md). Threat model:
[docs/threat-model.md](docs/threat-model.md).

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
```

## License

MIT.
