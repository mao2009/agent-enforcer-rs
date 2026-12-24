# Evaluation Criteria (R9)

A lane is not successful based on code, comments or tests alone. Required
evidence must match actual code at the reviewed HEAD.

## Required quality gates

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace`
- `cargo build --release --workspace`
- daemon real-process test
- 64-way concurrent approval test
- restart and recovery test
- separate-UID test
- forced-execution-boundary test
- CLI/MCP integration test
- adversarial test
- GitHub Actions
- independent code review with zero MERGE_BLOCKER findings

## Required lane evidence

- actual starting HEAD
- product code change
- RED before fix
- GREEN after fix
- regression tests for legitimate operations
- failure-mode behaviour
- unresolved CR list
- independent evaluator result

## Completion rules

- All existing CRs resolved.
- Forced execution boundary established.
- Approval ledger established.
- Audit established.
- CLI/MCP integration complete.
- Independent review has zero MERGE_BLOCKER findings.
- Required CI passes.

Outcome labels: `SECURITY_CONVERGED`, `SECURITY_SIGNIFICANTLY_ADVANCED`,
`BLOCKED_EXTERNAL`, or `PARTIAL_CHECKPOINT`.
