# CR Registry (R9)

Statuses: `RESOLVED` has commit evidence; `OPEN` remains; `VERIFY` needs
independent confirmation. Assignments are Supervisor-controlled.

## Open / assigned findings

| ID | Severity | Status | Lane | Target / scope |
|---|---|---|---|---|
| CR-R5-04 | CRITICAL | OPEN | R9-B | trusted execution boundary |
| CR-R5-05 | CRITICAL | VERIFY | R9-C | default-deny completeness |
| CR-R5-08 | HIGH | OPEN | R9-B/C | socket mode vs separate UID |
| CR-R5-09 | HIGH | OPEN | R9-C | state dir owner verification |
| CR-R5-10 | HIGH | OPEN | R9-C | state file owner/perm verification |
| CR-R5-11 | HIGH | OPEN | R9-C | TOCTOU on state files |
| CR-R5-12 | HIGH | OPEN | R9-B/C | safe file open for approvals |
| CR-R5-13 | HIGH | OPEN | R9-C | capability target binding |
| CR-R5-14 | HIGH | OPEN | R9-A/C | lock before state load |
| CR-R5-20 | MAJOR | OPEN | R9-A | parent dir persistence |
| R8-NEW-01 | TBD | OPEN | R9-A | approval consumption state mutation follow-up |
| R8-NEW-02 | TBD | OPEN | R9-A | revocation load hardening follow-up |

## Resolved with commit evidence (must be re-verified during integration)

| ID | Severity | Status | Evidence |
|---|---|---|---|
| CR-R5-01 | CRITICAL | RESOLVED | R6 `2aa7348` shared approval ledger |
| CR-R5-02 | CRITICAL | RESOLVED | R7 `f644fff` fail-closed ledger load |
| CR-R5-03 | CRITICAL | RESOLVED | R7 `5f3dd1c` audit persistence |
| CR-R5-06 | HIGH | RESOLVED | R7 `f0599fe` invalid SHA rejection |
| CR-R5-07 | HIGH | RESOLVED | R7 `e8952ad` request size checks |
| CR-R5-15 | MAJOR | RESOLVED | R7 `e8952ad` unwrap hardening |
| CR-R5-16 | MAJOR | RESOLVED | R7 `e8952ad` connection count handling |
| CR-R5-17 | MAJOR | RESOLVED | R7 `e8952ad` timeout handling |
| CR-R5-18 | MAJOR | RESOLVED | R7 `e8952ad` identity map handling |
| CR-R5-19 | MAJOR | RESOLVED | R7 `e8952ad` unknown fields rejection |

## Historical

CR-01..08, CR-R3-01..15 and CR-R4-01..20 are tracked in prior rounds and
must remain closed unless R9 integration exposes a regression.
