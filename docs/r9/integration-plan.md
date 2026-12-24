# Integration Plan (R9)

## Order

1. Approval ledger and state management (R9-A).
2. Trusted executor and OS permission separation (R9-B).
3. Authorization, audit and daemon robustness (R9-C).
4. CLI/MCP paths.
5. Full integration tests.

## Conflict rules

- Security contracts in `docs/r9/interface-contract.md` must not be weakened
  to resolve conflicts.
- If a lane change touches a shared contract, stop and escalate to Supervisor.
- Audit persistence failures remain fail-closed for protected operations.
- Unknown UIDs, unknown operations and identity mismatches remain DENY.
- Trusted executor remains typed-only.
