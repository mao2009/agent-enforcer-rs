# CR Ledger

## Open findings

| ID | Severity | Status | Target |
|---|---|---|---|
| CR-R5-01 | CRITICAL | OPEN | daemon/src/main.rs (per-connection ApprovalLedger clone) |
| CR-R5-02 | CRITICAL | OPEN | daemon/src/main.rs (unwrap_or_default on ledger load) |
| CR-R5-03 | CRITICAL | OPEN | daemon/src/main.rs (audit not persisted) |
| CR-R5-04 | CRITICAL | OPEN | daemon (no trusted execution boundary) |
| CR-R5-05 | CRITICAL | OPEN | daemon default-deny incomplete |
| CR-R5-06 | HIGH | OPEN | daemon SHA parse (None conversion) |
| CR-R5-07 | HIGH | OPEN | request size checked after read |
| CR-R5-08 | HIGH | OPEN | socket 0600 vs separate UID |
| CR-R5-09 | HIGH | OPEN | state dir owner not verified |
| CR-R5-10 | HIGH | OPEN | state file owner/perm not verified |
| CR-R5-11 | HIGH | OPEN | TOCTOU on state files |
| CR-R5-12 | HIGH | OPEN | safe file open for approvals |
| CR-R5-13 | HIGH | OPEN | capability target binding |
| CR-R5-14 | HIGH | OPEN | lock before state load |
| CR-R5-15 | MAJOR | OPEN | unwrap panic |
| CR-R5-16 | MAJOR | OPEN | connection count leak on panic |
| CR-R5-17 | MAJOR | OPEN | timeout set failure ignored |
| CR-R5-18 | MAJOR | OPEN | identity map invalid lines silent |
| CR-R5-19 | MAJOR | OPEN | unknown JSON fields accepted |
| CR-R5-20 | MAJOR | OPEN | parent dir persistence |

## Historical

CR-01..08, CR-R3-01..15, CR-R4-01..20 tracked in prior rounds.
