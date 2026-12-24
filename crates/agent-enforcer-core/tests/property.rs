//! Property-based invariants for the core.
//!
//! These complement the example tests: the claims below must hold for all
//! inputs, not just the ones someone thought of.

use proptest::prelude::*;

use agent_enforcer_core::approval::{ApprovalCheck, ApprovalKind, ApprovalToken, OwnerKey};
use agent_enforcer_core::canonical::canonical_digest;
use agent_enforcer_core::ids::{CommitSha, Digest};
use agent_enforcer_core::operation::{Actor, OperationRequest, OperationTarget};
use agent_enforcer_core::path::validate_repo_relative;
use agent_enforcer_core::policy::Policy;

fn policy() -> Policy {
    Policy::from_toml_str(
        r#"
schema_version = 1
[enforcer]
name = "agent-enforcer"
version = "1.0.0"
[agents.owner]
kind = "owner"
[agents.owner2]
kind = "owner"
[agents.worker]
kind = "worker"
"#,
    )
    .unwrap()
}

fn approval_policy() -> Policy {
    Policy::from_toml_str(
        r#"
schema_version = 1
[enforcer]
name = "agent-enforcer"
version = "1.0.0"
[agents.owner]
kind = "owner"
[agents.owner2]
kind = "owner"
[agents.worker]
kind = "worker"
[approvals]
require_single_use = false
"#,
    )
    .unwrap()
}

fn request(operation: &str, requested_at: &str, approval: Option<&str>) -> OperationRequest {
    OperationRequest {
        schema_version: 1,
        operation: operation.into(),
        actor: Actor {
            agent_id: "worker".into(),
            session_id: "s".into(),
            task_id: None,
        },
        target: OperationTarget {
            repository: Some("r".into()),
            paths: vec!["src/a.rs".into()],
            head_sha: Some(CommitSha::parse("abc1234").unwrap()),
            ..Default::default()
        },
        requested_at: requested_at.into(),
        justification: None,
        approval_id: approval.map(str::to_string),
        nonce: None,
        metadata: Default::default(),
    }
}

proptest! {
    #[test]
    fn accepted_paths_are_relative_and_have_no_parent(p in ".{0,40}") {
        if let Ok(normalized) = validate_repo_relative(&p) {
            prop_assert!(!normalized.starts_with('/'));
            prop_assert!(!normalized.split('/').any(|c| c == ".."));
            prop_assert!(!normalized.contains('\\'));
            prop_assert!(!normalized.contains('\0'));
        }
    }

    #[test]
    fn request_digest_ignores_time_and_approval_claim(
        t1 in "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",
        t2 in "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",
        ap in "[a-z0-9]{0,20}",
    ) {
        let a = request("git.push", &t1, None);
        let b = request("git.push", &t2, if ap.is_empty() { None } else { Some(&ap) });
        prop_assert_eq!(a.request_digest().unwrap(), b.request_digest().unwrap());
    }

    #[test]
    fn request_digest_changes_with_target(
        path in "[a-z]{1,10}(/[a-z]{1,10}){0,3}",
    ) {
        let mut a = request("git.push", "2026-01-01T00:00:00Z", None);
        let mut b = a.clone();
        a.target.paths = vec![path.clone()];
        b.target.paths = vec![format!("{path}/other")];
        prop_assert_ne!(a.request_digest().unwrap(), b.request_digest().unwrap());
    }

    #[test]
    fn approval_validity_is_exactly_exhaustion(max_uses in 1u32..5, used in 0usize..6) {
        let p = approval_policy();
        let key = OwnerKey::generate();
        let req = request("git.push", "2026-01-01T00:00:00Z", Some("ap"));
        let mut token = ApprovalToken {
            schema_version: 1,
            kind: ApprovalKind::Approval,
            approval_id: "ap".into(),
            issuer_agent: "owner".into(),
            issuer_key_id: key.key_id(),
            subject_agent: "worker".into(),
            requested_by: "worker".into(),
            operation: "git.push".into(),
            target: req.target.clone(),
            request_digest: req.request_digest().unwrap(),
            policy_digest: p.digest(),
            head_sha: req.target.head_sha.clone(),
            issued_at: "2026-01-01T00:00:00Z".into(),
            expires_at: "2026-01-01T01:00:00Z".into(),
            single_use: max_uses == 1,
            max_uses,
            nonce: "n".into(),
            delegated_capability: None,
            signature: String::new(),
        };
        token.signature = key.sign_hex(&token.signing_payload());
        let mut uses = Vec::new();
        for i in 0..used {
            uses.push(agent_enforcer_core::approval::ApprovalUse {
                schema_version: 1,
                approval_id: "ap".into(),
                nonce: "n".into(),
                used_at: format!("2026-01-01T00:0{i}:00Z"),
                used_by_agent: "worker".into(),
                request_digest: req.request_digest().unwrap(),
                policy_digest: p.digest(),
                audit_event_id: None,
            });
        }
        let tokens_jsonl = serde_json::to_string(&token).unwrap() + "\n";
        let uses_jsonl = uses
            .iter()
            .map(|u| serde_json::to_string(u).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        let ledger = agent_enforcer_core::approval::ApprovalLedger::from_jsonl_with_revocations(
            &tokens_jsonl,
            &uses_jsonl,
            "",
        )
        .unwrap();
        let now = agent_enforcer_core::timeutil::parse("n", "2026-01-01T00:10:00Z").unwrap();
        match ledger.check(&req, &p, &key.public(), now) {
            ApprovalCheck::Valid(v) => {
                prop_assert!(used < max_uses as usize);
                prop_assert_eq!(v.remaining_uses, max_uses - used as u32);
            }
            ApprovalCheck::Invalid { code, .. } => {
                prop_assert!(used >= max_uses as usize);
                prop_assert_eq!(code, "APPROVAL_EXHAUSTED");
            }
            ApprovalCheck::Missing { .. } => prop_assert!(false, "approval was present"),
        }
    }

    #[test]
    fn policy_toml_round_trip_preserves_digest(extra in "[a-z ]{0,30}") {
        let p = policy();
        let text = format!(
            r#"schema_version = 1
[enforcer]
name = "agent-enforcer"
version = "1.0.0"
[agents.owner]
kind = "owner"
[agents.owner2]
kind = "owner"
[agents.worker]
kind = "worker"
[approvals]
default_ttl_seconds = 3600
max_ttl_seconds = 86400
# {extra}
"#
        );
        let q = Policy::from_toml_str(&text).unwrap();
        prop_assert_eq!(p.digest(), q.digest());
    }

    #[test]
    fn canonical_digest_is_insertion_order_independent(
        a in "[a-z]{1,8}",
        b in "[a-z]{1,8}",
        x in any::<i64>(),
        y in any::<i64>(),
    ) {
        prop_assume!(a != b);
        let v1 = serde_json::json!({a.clone(): x, b.clone(): y});
        let v2 = serde_json::json!({b: y, a: x});
        prop_assert_eq!(canonical_digest(&v1), canonical_digest(&v2));
        let _ = Digest::parse("a".repeat(64)).unwrap();
    }
}
