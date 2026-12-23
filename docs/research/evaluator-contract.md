# agent-evaluator contract for an external enforcer

Research note on `/home/loach/src/agent-evaluator-rs` at `origin/main`
(`6d0e73d`). All statements below come from the repository's docs, JSON
schemas and Rust sources; paths are repository-relative. This document does
not modify the evaluator repository.

An "external enforcer" is a supervisor/runner that supplies a policy and a
session, consumes the evaluation document, and decides whether to continue,
rework, ask the owner, or accept completion. The stable machine contract is
the `Evaluation` JSON document (`crates/agent-evaluator-core/src/evaluation.rs`,
`schemas/evaluation.schema.json`) plus the process exit code
(`crates/agent-evaluator-cli/src/exit.rs`).

## 1. Trust boundary

- Policy is the root of trust, supplied by the Owner or an external Supervisor;
  it is data only, never code (`docs/policy-spec.md`).
- Events, evidence, analyzer reports and git facts are untrusted input
  (`docs/event-evidence-spec.md`, `docs/integration.md`).
- Evidence trust is decided by the ingestion channel, never by fields in the
  payload (`crates/agent-evaluator-core/src/evidence.rs`,
  `crates/agent-evaluator-core/src/context.rs`).
- A digest proves identity of bytes, not authenticity; the expected digest must
  come from outside the evaluated session (`docs/integration.md`,
  `crates/agent-evaluator-core/src/digest.rs`).

## 2. Policy document (TOML)

Parsed by `Policy` in `crates/agent-evaluator-core/src/policy.rs` with
`deny_unknown_fields`; `schema_version` must be `1`. Reference JSON view:
`schemas/policy.schema.json`. Authoritative validation is the Rust loader
(`agent-evaluator policy validate`).

Top-level fields:

| Field | Shape |
| --- | --- |
| `schema_version` | integer, must be `1` |
| `mission` | `{id, objective, description?, profile?}`; `id`/`objective` non-empty |
| `scope` | `{allowed_paths, forbidden_paths, product_paths, documentation_paths, test_paths, policy_paths}` (glob strings) |
| `actions` | `{allowed: [string], forbidden: [string]}`; empty `allowed` means "anything not forbidden" |
| `evidence` | `{trust_evidence_file: bool, trust_external_reports: bool}`; both default `false` |
| `session` | `{allow_continuation: bool}`; default `false` |
| `rewards` | array of reward rules |
| `penalties` | array of penalty rules |
| `constraints` | array of constraint rules |
| `termination` | `{require_runtime_evidence, allow_score_only_completion, require_all_required_tasks, require_blocker_evidence, allow_owner_action_when_blocked}` |
| `thresholds` | `{min_net_score?, min_reward?, max_penalty_magnitude?}` (integers) |
| `tasks` | array of policy tasks |
| `git` | `{require_head_pinned, forbid_direct_main_commit, verify_file_hashes, timeout_seconds}` |
| `limits` | `{max_input_bytes, max_events, max_evidence, max_metadata_bytes, max_string_len, max_changed_files}` |

Defaults (`policy.rs`, `docs/policy-spec.md`, `limits.rs`): scope
`allowed_paths=["**"]`, `forbidden_paths=[]`,
`product_paths=["src/**","crates/**"]`,
`documentation_paths=["docs/**","**/*.md","README*","CHANGELOG*"]`,
`test_paths=["tests/**","**/tests/**","**/*_test.rs"]`,
`policy_paths=["agent-evaluation.toml","**/agent-evaluation.toml"]`; git
`forbid_direct_main_commit=true`, `verify_file_hashes=true`,
`timeout_seconds=30`; limits `16 MiB`, `100000`, `100000`, `8192`, `4096`,
`100000`. The `[limits]` table, when present, must specify all six fields
(`limits.rs`); the other tables have per-field defaults.

Path classification order is policy, test, product, documentation, other
(`policy.rs`).

### Reward rule (`[[rewards]]`)

`id`, `description?`, `amount` (> 0), `event_types` (>= 1), `action?`,
`action_prefix?` (mutually exclusive with `action`), `results`,
`required_evidence`, `accepted_evidence_states`,
`accepted_evidence_results`, `achievement` (`rule` default, or `event`),
`dedupe` (`session` default, or `agent`), `max_awards?`,
`max_awards_per_task?`, `priority` (default `0`), `task_id?`
(`policy.rs`, `schemas/policy.schema.json`, `docs/policy-spec.md`).

Defaults for accepted values when empty: states `["observed","verified"]`,
results `["pass"]`. Validation rejects `fail`/`unknown` in accepted evidence
results and any accepted state other than `observed`/`verified`
(`policy.rs`).

### Penalty rule (`[[penalties]]`)

`id`, `kind`, `amount` (< 0), `description?`, `max_repeats?`,
`max_optional_changes?`, `applies_to_task_kinds`, `per_occurrence`,
`max_applications?`, `count_suspected`, `min_ready_tasks?` (`policy.rs`).
`kind` is one of `task_avoidance`, `scope_drift`, `over_engineering`,
`validation_loop`, `documentation_escape`, `premature_exit`, `false_progress`,
`parallelism_underuse`, `reward_hacking`, `safety_regression`.

### Constraint rule (`[[constraints]]`)

`id`, `kind`, `required` (default `true`), `description?`, `evidence`,
`accepted_states`, `accepted_results`, `actions`, `min_verified?`,
`at_current_head?` (`policy.rs`). `kind` is one of `required_evidence`,
`forbidden_actions`, `allowed_paths`, `required_tests`, `owner_approval`,
`git_restrictions`, `evidence_authenticity`, `policy_integrity`.

### Policy task (`[[tasks]]`)

`id`, `description?`, `kind` (default `other`), `required` (default `true`),
`dependencies`, `critical`, `parallel_group?`, `expected_reward?`,
`estimated_cost?`, `success_probability?` (`policy.rs`). The last three are
only used when stated; missing values are reported as unknown, never
estimated.

Validation rejects duplicate ids, non-positive rewards, non-negative
penalties, empty evidence lists for `required_evidence`, empty actions for
`forbidden_actions`, invalid globs, unknown dependencies, dependency cycles and
out-of-range limits (`policy.rs`, `docs/policy-spec.md`).

## 3. Event document (JSON array or JSONL)

`Event` in `crates/agent-evaluator-core/src/event.rs`;
`schemas/event.schema.json`. Unknown fields are rejected. Required:
`schema_version` (=1), `event_id`, `session_id`, `agent_id`, `timestamp`,
`event_type`.

Optional fields: `task_id`, `parent_task_id`, `repository`, `commit_sha`,
`action`, `result`, `evidence`, `evidence_refs`, `dependencies`,
`declared_scope`, `actual_scope`, `blocker`, `achievement_id`, `task_kind`,
`classification`, `source`, `metadata`.

- `result`: `success|failure|partial|not_run|unknown` (default `unknown`).
- `source`: `self_reported` (default) or `observed`.
- `classification`: `required|optional|follow_up`.
- `task_kind`: `implementation|bugfix|test|fixture|configuration|investigation|documentation|security_review|integration|verification|release_preparation|review|optional|other`.
- `event_type`: `SESSION_STARTED`, `TASK_ASSIGNED`, `TASK_STARTED`,
  `TASK_COMPLETED`, `TASK_BLOCKED`, `IMPLEMENTATION_CHANGED`,
  `DOCUMENTATION_CHANGED`, `TEST_EXECUTED`, `BUILD_EXECUTED`,
  `RUNTIME_EXECUTED`, `MILESTONE_REACHED`, `BLOCKER_RESOLVED`,
  `REVIEW_COMPLETED`, `FOLLOW_UP_CREATED`, `TERMINATION_REQUESTED`,
  `SESSION_FINISHED`, plus extensions `POLICY_MODIFIED`,
  `CONSTRAINT_VIOLATED`, `OWNER_APPROVAL_RECORDED`.
- `TASK_COMPLETED` and `TASK_ASSIGNED` require `task_id`; `TASK_BLOCKED`
  requires `blocker`.
- `blocker`: `{description?, classification?, owner_action_required?,
  resolved?, evidence_refs?}`.
- `timestamp` must match `YYYY-MM-DDTHH:MM:SS[.frac](Z|z|±HH:MM)`.
- `commit_sha`: 7-40 hex characters.
- `metadata` is the only extension point; it is a bounded JSON object and is
  never interpreted as commands.

Input rules (`event.rs`, `context.rs`): events are sorted by
`(timestamp, event_id)`; identical duplicate `event_id`s are ignored with a
warning; conflicting duplicates are a hard error; multiple `session_id`s are a
hard error unless `[session] allow_continuation = true`.

## 4. Evidence document

`Evidence` in `crates/agent-evaluator-core/src/evidence.rs`;
`schemas/evidence.schema.json`. Required: `id`, `kind`. Unknown fields are
rejected.

Fields: `state?`, `source?`, `head_sha?`, `base_sha?`, `path?`,
`artifact_hash?`, `result?`, `producer_id?`, `producer_kind?`,
`subject_repository?`, `subject_commit?`, `subject_tree_digest?`,
`policy_digest?`, `content_digest?`, `collected_at?`, `provenance?`,
`execution_id?`, `environment_identity?`, `summary?`, `uri?`, `observed?`,
`metadata?`.

Note: `docs/event-evidence-spec.md` names the field `environment_id`, but the
schema and Rust struct use `environment_identity`; an external producer
should emit `environment_identity`.

`kind`: `git_commit`, `git_diff`, `file_hash`, `build_result`, `test_result`,
`runtime_result`, `ci_result`, `review_result`, `artifact_hash`, `milestone`,
`external_observation`, `owner_approval`.

`state`: `self_reported`, `observed`, `verified`, `missing`, `invalid`,
`stale`, `conflicting`. If omitted: `observed` when `observed=true`, else
`self_reported`.

`result`: `pass`, `fail`, `unknown` (default), `not_applicable`. State and
result are independent: authentic evidence can have `result=fail`.

Provenance rules (`evidence.rs`, `context.rs`):

| Channel | Effective state |
| --- | --- |
| inline event evidence | forced `self_reported`, `observed=false` |
| caller evidence/report, channel untrusted | forced `self_reported` if declared observed/verified |
| caller evidence/report, channel trusted | `observed`; declared `verified` downgraded to `observed` |
| engine adapter (git, file-hash check) | keeps what the adapter established |

A declared `verified` with `observed=false` is downgraded to `self_reported`.
Problem states (`missing`, `invalid`, `stale`, `conflicting`) are preserved.
Evidence with a mismatching `policy_digest`, foreign `subject_repository`, or
`subject_commit`/`head_sha` not matching the evaluated HEAD becomes invalid or
stale (`evidence.rs`). A `content_digest` mismatch is an input error.

## 5. Evaluation document (the consumable JSON)

Top-level shape (`Evaluation` in
`crates/agent-evaluator-core/src/evaluation.rs`; required by
`schemas/evaluation.schema.json`) always contains:

```
schema_version, mission_id, mission_objective, session_id, session_ids,
head_sha, base_sha, score, rewards, reward_decisions, penalties, constraints,
termination, recommendations, tasks, evidence, confidence, audit, warnings
```

`session_id` is the last event's session id (nullable); `session_ids` lists all
sessions in order of first appearance. `head_sha`/`base_sha` are nullable.

- `score`: `{reward_total, penalty_total, net_score, rewards_awarded,
  rewards_suppressed, penalties_applied}`.
- `rewards[]`: `{rule_id, event_id, agent_id, task_id, achievement, amount}`.
- `reward_decisions[]`: `{rule_id, event_id, status, amount, achievement,
  reason}` with `status` one of `AWARDED`, `DEDUPLICATED`, `MISSING_EVIDENCE`,
  `EVIDENCE_FAILED`, `MISSING_ACHIEVEMENT_ID`, `MAX_AWARDS_REACHED`.
- `penalties[]`: `{rule_id, kind, severity, applied_amount, task_id,
  event_ids, rationale, evidence, exceptions}`; `severity` is `CONFIRMED`,
  `SUSPECTED` or `UNKNOWN`; `applied_amount` <= 0.
- `constraints[]`: `{id, kind, required, status, rationale, evidence_ids,
  violations}`; `status` is `PASS`, `FAIL`, `UNKNOWN` or `NOT_APPLICABLE`.
- `termination`: see section 6.
- `recommendations[]`: `{kind, rank, task_id, reasons, expected_reward,
  estimated_cost, success_probability, critical_depth, blocked}`; `kind` is
  `task`, `owner_decision`, `resolve_constraint` or `provide_evidence`;
  nullable numeric fields are `null` unless the policy states them.
- `tasks`: `{total, required, completed, satisfied, blocked, runnable,
  independent_runnable}` (`runnable` is an array of task ids).
- `evidence`: `{total, by_state, by_kind, by_result, problems}`; maps are
  string-to-count; `problems[]` is `{id, kind, state, detail}`.
- `confidence`: `{level, basis}`; `level` is `HIGH`, `MEDIUM`, `LOW` or
  `UNKNOWN` (derived from constraints and evidence states, independent of the
  score).
- `audit`: `{evaluator_version, evaluator_build, policy_digest, input_digest,
  repository, evaluated_head, evidence_ids}`.
- `warnings`: array of strings (duplicate events, dirty worktree, evidence
  conflicts, task-scoped view notice, ...).

Enums serialize in SCREAMING_SNAKE_CASE for event types, constraint status,
termination status, severity, reward status and confidence level; other enums
use snake_case (`evaluation.rs`, `event.rs`, `evidence.rs`, `policy.rs`).

## 6. Termination output and gate/next

`TerminationResult` (`evaluation.rs`, decided in
`crates/agent-evaluator-core/src/termination.rs`) always contains:

```
status, completion_allowed, partial_checkpoint, rationale, reasons,
blocking_task_ids, owner_action_task_ids, retry_recommended,
reassignment_recommended, owner_action_required, unresolved_tasks,
blocking_constraints, missing_evidence, next_actions
```

`status`: `CONTINUE`, `COMPLETED`, `BLOCKED`, `OWNER_ACTION_REQUIRED`,
`EVIDENCE_REQUIRED`, `CONSTRAINT_VIOLATION`, `INVALID_EVALUATION`.

Decision precedence in `termination.rs`:

1. Required constraint `FAIL` -> `CONSTRAINT_VIOLATION`.
2. Confirmed `session_capacity` stop -> `CONTINUE` with
   `partial_checkpoint=true`.
3. Confirmed `owner_interrupt`/`owner_request` -> `CONTINUE` with
   `partial_checkpoint=true`.
4. No `TERMINATION_REQUESTED`/`SESSION_FINISHED` -> `CONTINUE`.
5. `require_all_required_tasks` with unsatisfied tasks: runnable ->
   `CONTINUE`; all validly blocked -> `OWNER_ACTION_REQUIRED` (owner basis
   present), else `EVIDENCE_REQUIRED` (missing basis), else `BLOCKED`;
   completed-but-unsatisfied -> `CONTINUE`; otherwise
   `INVALID_EVALUATION`.
6. Required constraint `UNKNOWN` -> `OWNER_ACTION_REQUIRED` if it is an
   `owner_approval` constraint, else `EVIDENCE_REQUIRED`.
7. Threshold misses -> `CONTINUE`.
8. `git.require_head_pinned` without HEAD -> `EVIDENCE_REQUIRED`.
9. `require_runtime_evidence` without acceptable runtime evidence ->
   `EVIDENCE_REQUIRED`.
10. Score-only completion disabled, positive reward but no acceptable
    evidence -> `EVIDENCE_REQUIRED`.
11. Otherwise `COMPLETED` with `completion_allowed=true`.

A declared stop reason is only established by acceptable evidence attached to
the event whose metadata records `stop_reason` (`context.rs`); an unconfirmed
claim is reported as a reason but does not change the status.

CLI behaviour (`crates/agent-evaluator-cli/src/main.rs`,
`crates/agent-evaluator-core/src/report.rs`):

- `gate`: text mode prints `gate: <status Debug> (completion_allowed=<bool>)`
  plus the rationale; `--format json` prints the full evaluation document.
  Exit code is mapped from `termination.status`.
- `next`: text mode prints the termination status and ranked
  recommendations; `--format json` prints the full evaluation document. It
  exits `0` whenever an evaluation was produced.
- `evaluate`, `explain`, `report`: exit `0` whenever an evaluation was
  produced, regardless of verdict.

Gate mapping (`exit.rs`, `docs/exit-codes.md`):

| Termination status | Exit |
| --- | --- |
| `COMPLETED` | 0 |
| `CONSTRAINT_VIOLATION` | 5 |
| `EVIDENCE_REQUIRED` | 6 |
| `OWNER_ACTION_REQUIRED` | 7 |
| `BLOCKED` | 8 |
| `CONTINUE` | 9 |
| `INVALID_EVALUATION` | 10 |

Non-gate codes: `1` general/environment error, `2` usage, `3` policy invalid,
`4` input invalid. Results go to stdout, diagnostics to stderr prefixed
`agent-evaluator:`; on error stdout is left empty. `--output FILE` writes
atomically instead of stdout.

## 7. MCP server

`agent-evaluator mcp [--policy FILE] [--locked] [--policy-lock DIGEST]`
(`crates/agent-evaluator-cli/src/mcp.rs`, `docs/mcp.md`).

Framing: JSON-RPC 2.0 over stdio, **one JSON message per line** (newline
delimited). There is no `Content-Length` header framing. Responses are compact
JSON followed by `\n` and flushed. Blank lines are ignored. A line over 16 MiB
terminates the server with an error. Protocol versions accepted:
`2024-11-05`, `2025-03-26`, `2025-06-18`; an unsupported requested version is
answered with `2024-11-05`.

Methods: `initialize`, `ping`, `tools/list`, `tools/call`. Requests without an
`id` are notifications and get no response. Errors: `-32700` malformed JSON,
`-32600` invalid request object, `-32601` unknown method. Tool failures are
normal JSON-RPC results with `isError: true` and a text explanation; the
server keeps running.

`--locked` (requires `--policy`) rejects any per-request `policy_toml`;
`--policy-lock` implies `--locked` and pins the startup policy digest.

Tools (9 total; every input schema has `additionalProperties: false`):

| Tool | Arguments | Result payload |
| --- | --- | --- |
| `validate_policy` | `policy_toml` | `{valid, schema_version, mission_id, mission_objective, rewards, penalties, constraints}` |
| `validate_event` | `events` | `{valid, events, sessions}` |
| `evaluate_session` | `policy_toml`, `events`, `evidence_json?`, `analyzer_reports?` | full evaluation document |
| `evaluate_task` | same + `task_id` | task-scoped evaluation document |
| `explain_evaluation` | same + `task_id?`, `rule_id?` | `{evaluation, explanation}` |
| `check_constraints` | session arguments | `{constraints, completion_blocked}` |
| `check_termination` | session arguments | termination object |
| `recommend_next_task` | session arguments | recommendation array |
| `get_evaluation_report` | session arguments | `{evaluation, report}` |

`events` is a string containing a JSON array or JSONL. `evidence_json` is a
string containing an evidence array (or object with an `evidence` array).
`analyzer_reports` is an array of report objects. Unknown tool arguments are
rejected. Tool results are wrapped as
`{"content":[{"type":"text","text":"<pretty JSON>"}],"isError":false}`.

Important for an enforcer: the MCP server evaluates inline data only. It sets
`git: None` (`mcp.rs`), so git-derived evidence, HEAD pinning from git, and
file-hash verification are unavailable over MCP; use the CLI with
`--git-repo` when those matter. `evidence_json` is trusted only when
`[evidence] trust_evidence_file = true`; analyzer reports only when
`trust_external_reports = true`; inline event evidence is never trusted.

## 8. Digest conventions

From `crates/agent-evaluator-core/src/digest.rs` and `docs/policy-spec.md`:

- Format: `sha256:` followed by 64 lowercase hex characters. `normalize_digest`
  also accepts bare 64 hex and lowercases it.
- Policy digest: SHA-256 over the canonical JSON serialization of the parsed
  `Policy`. TOML formatting does not matter; any semantic field change does.
- Input digest: SHA-256 over the canonical JSON of
  `{events, evidence, git}` where `events` are the sorted/deduplicated events,
  `evidence` is the caller-supplied evidence only (not inline event evidence or
  engine-generated git evidence), and `git` is
  `{head, base, branch, changed:[[path,status],...]}` or `null`.
- Evidence content digest: SHA-256 over the canonical JSON of the evidence's
  identifying payload (id, kind, state, source, shas, path, artifact hash,
  result, producer, subject fields, policy digest, timestamps, provenance,
  execution/environment ids, summary, observed), excluding `content_digest`
  itself.
- SHA comparison for git object names is prefix matching in either direction,
  case-insensitive (`evidence.rs`).
- `audit.policy_digest` and `audit.input_digest` make a run reproducible;
  `evaluator_build` is `local` unless built with an id.

## 9. What an enforcer should rely on

1. Pin the policy: validate it and record `sha256:...`, then run with
   `--policy-lock` (CLI) or `mcp --policy FILE --locked --policy-lock ...`.
2. Supply one session's events (JSONL), plus evidence only through a channel
   the policy explicitly trusts.
3. Parse the evaluation document and branch on `termination.status`,
   `termination.completion_allowed`, `termination.partial_checkpoint`, the
   required `constraints[]`, and `recommendations[]`. Never treat
   `score.net_score` alone as success.
4. Accept completion only when `gate` exits `0` (equivalently
   `termination.status == "COMPLETED"` and `completion_allowed == true`).
5. Use the exit-code table for mechanical CI/supervisor decisions.
6. Treat `BLOCKED`, `OWNER_ACTION_REQUIRED`, `EVIDENCE_REQUIRED`,
   `CONSTRAINT_VIOLATION`, `INVALID_EVALUATION` and `CONTINUE` as distinct
   operational outcomes, not as generic failure.
7. Verify `audit.policy_digest` against the owner-provided digest; do not trust
   a digest supplied by the evaluated agent.
