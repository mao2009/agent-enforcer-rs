# Shared Interface Contract (R9)

These contracts are Supervisor-controlled. A lane may not change them without
explicit Supervisor approval.

## Base and integration

- Base HEAD: `87d87a8ec912c6e9abd72854135070fe5f501a17`
- Integration branch: `r9/integration`
- Integration order: approval ledger/state; trusted executor; authorization/audit/daemon; CLI/MCP; full integration tests.

## Daemon protocol

- Transport: Unix domain socket, newline-delimited JSON.
- Request schema version: `1`; unknown fields rejected.
- Trusted identity comes only from OS peer credentials and the Owner-managed UID map.
- Self-reported `agent_id` must equal the trusted identity.
- Known operations list is shared; unknown operations are denied.
- Default deny: no matching capability and no owner-only operation means DENY.

## State files

Located in one state directory:

- `policy.toml`
- `owner.pub`
- `approvals.jsonl`
- `approval-uses.jsonl`
- `approval-revocations.jsonl`
- `audit.jsonl`
- `identities.toml`
- `daemon.lock`
- `enforcer.sock`

State directory must be a real directory, not a symlink, and must not be
group/other writable. State files must not be symlinks.

## Approval ledger

- Tokens, uses and revocations are append-only JSONL.
- Single-use consumption must be persisted before success is returned.
- Persistence failure on protected operations is a failure, not a warning.
- Revocations must be loaded at daemon startup.

## Trusted executor

- Only typed operations are accepted; no shell strings or arbitrary commands.
- Paths must remain within the configured root.
- Path traversal, absolute paths, NUL bytes and symlink components are rejected.
- Trusted execution is the only path for protected resource mutation.

## Audit

- Audit append failures on protected operations cause DENY.
- Audit verification remains a required quality gate.

## Concurrency and limits

- `MAX_REQUEST_BYTES = 65536`
- `MAX_CONCURRENT = 64`
- `READ_TIMEOUT = WRITE_TIMEOUT = 10s`

## Evaluator integration

- Completion is accepted only when `agent-evaluator gate` exits `0`
  (`termination.status == COMPLETED` and `completion_allowed == true`).
- Required, blocked, and missing-evidence states are distinct and must not be
  collapsed into success.
