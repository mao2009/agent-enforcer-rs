# R9 Supervisor Environment

## Base

- Repository: `mao2009/agent-enforcer-rs`
- Base branch: `r8/security-convergence`
- Base HEAD: `87d87a8ec912c6e9abd72854135070fe5f501a17`
- Integration branch: `r9/integration` (created from base HEAD)
- Evaluator repository: `/home/loach/src/agent-evaluator-rs` at `6d0e73d` (reference only; not modified)

## Lane worktrees

| Lane | Branch | Worktree | Status observed by Supervisor |
|---|---|---|---|
| R9-A | `r9/a-approval-ledger` | `/home/loach/src/agent-enforcer-rs-r9a` | clean at base HEAD |
| R9-B | `r9/b-trusted-executor` | `/home/loach/src/agent-enforcer-rs` (original worktree) | in progress; uncommitted trusted-executor changes present |
| R9-C | `r9/c-authorization-audit` | `/home/loach/src/agent-enforcer-rs-r9c` | clean at base HEAD |
| R9-E | not yet created | none | not started |
| R9-S | `r9/integration` | `/home/loach/src/agent-enforcer-rs-r9-integration` | supervisor-controlled |

## Communication channels

- Shared repository state: Git branches and worktrees above.
- Coordination artifacts: files under `docs/r9/` on `r9/integration`.
- GitHub: repository `mao2009/agent-enforcer-rs`; open PRs R2-R7 are historical integration PRs. No Issues currently exist.
- Evaluator: external reference repository and CLI/MCP contract documented in `docs/research/evaluator-contract.md`.

## Constraints

- Owner approval is required for merge to `main`, publication, force-push, CI gate changes, and host privilege changes.
- Lane agents must not modify shared contracts without Supervisor approval.
- Lane agents must not modify evaluation criteria.
