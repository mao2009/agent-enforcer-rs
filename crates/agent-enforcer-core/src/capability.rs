//! Capability matching: does this agent hold a grant that covers this exact
//! operation, repository, path set, HEAD and time?

use time::OffsetDateTime;

use crate::approval::DelegatedCapability;
use crate::error::Result;
use crate::operation::OperationRequest;
use crate::policy::{CapabilityGrant, Policy};
use crate::timeutil;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilityCheck {
    /// A policy grant covers the request.
    Allowed {
        grant_id: String,
        requires_approval: bool,
    },
    /// A delegated capability covers the request.
    AllowedDelegated { grant_id: String, parent_id: String },
    /// No grant exists for this agent and operation.
    NoGrant,
    /// A grant exists but the repository is outside it.
    RepositoryOutOfScope { grant_id: String },
    /// A grant exists but at least one path is outside it.
    PathOutOfScope { grant_id: String, path: String },
    /// A grant exists but is expired.
    Expired { grant_id: String },
    /// A grant exists but is pinned to another HEAD.
    HeadMismatch { grant_id: String, expected: String },
    /// A grant exists but is not yet valid (expiry in the future is fine; this
    /// is for malformed times).
    Invalid { grant_id: String, detail: String },
}

impl CapabilityCheck {
    pub fn is_allowed(&self) -> bool {
        matches!(
            self,
            CapabilityCheck::Allowed { .. } | CapabilityCheck::AllowedDelegated { .. }
        )
    }

    pub fn grant_id(&self) -> Option<&str> {
        match self {
            CapabilityCheck::Allowed { grant_id, .. }
            | CapabilityCheck::AllowedDelegated { grant_id, .. }
            | CapabilityCheck::RepositoryOutOfScope { grant_id }
            | CapabilityCheck::PathOutOfScope { grant_id, .. }
            | CapabilityCheck::Expired { grant_id }
            | CapabilityCheck::HeadMismatch { grant_id, .. }
            | CapabilityCheck::Invalid { grant_id, .. } => Some(grant_id),
            CapabilityCheck::NoGrant => None,
        }
    }
}

/// Check the static policy grants and any active delegated capabilities.
///
/// Every candidate must match the operation, the repository and all paths.
/// A matching grant is not automatically usable: `requires_approval` is
/// returned to the caller, which performs the approval check.
pub fn check(
    policy: &Policy,
    request: &OperationRequest,
    delegations: &[DelegatedCapability],
    now: OffsetDateTime,
) -> Result<CapabilityCheck> {
    let mut closest: Option<CapabilityCheck> = None;

    for grant in policy.matching_capabilities(&request.actor.agent_id, &request.operation) {
        match check_grant(grant, request, now)? {
            CapabilityCheck::Allowed {
                grant_id,
                requires_approval,
            } => {
                return Ok(CapabilityCheck::Allowed {
                    grant_id,
                    requires_approval,
                })
            }
            other => {
                if closest.is_none() {
                    closest = Some(other);
                }
            }
        }
    }

    for d in delegations {
        if !d
            .operations
            .iter()
            .any(|p| crate::operation::operation_matches(p, &request.operation))
        {
            continue;
        }
        if !d.repositories.is_empty() {
            match &request.target.repository {
                Some(r)
                    if d.repositories
                        .iter()
                        .any(|p| crate::operation::operation_matches(p, r)) => {}
                _ => continue,
            }
        }
        let scope = crate::path::ScopeMatcher::build(&d.paths, &d.not_paths)?;
        if request.target.paths.iter().all(|p| scope.allows(p)) {
            if let Some(exp) = &d.expires_at {
                if timeutil::parse("delegated.expires_at", exp)? <= now {
                    closest.get_or_insert(CapabilityCheck::Expired {
                        grant_id: d.capability_id.clone(),
                    });
                    continue;
                }
            }
            return Ok(CapabilityCheck::AllowedDelegated {
                grant_id: d.capability_id.clone(),
                parent_id: d.parent_capability.clone(),
            });
        }
    }

    Ok(closest.unwrap_or(CapabilityCheck::NoGrant))
}

fn check_grant(
    grant: &CapabilityGrant,
    request: &OperationRequest,
    now: OffsetDateTime,
) -> Result<CapabilityCheck> {
    if grant.is_expired(now)? {
        return Ok(CapabilityCheck::Expired {
            grant_id: grant.id.clone(),
        });
    }
    if let Some(pin) = &grant.head_sha {
        match &request.target.head_sha {
            Some(h) if h.as_str() == pin => {}
            _ => {
                return Ok(CapabilityCheck::HeadMismatch {
                    grant_id: grant.id.clone(),
                    expected: pin.clone(),
                })
            }
        }
    }
    if !grant.matches_repository(request.target.repository.as_deref()) {
        return Ok(CapabilityCheck::RepositoryOutOfScope {
            grant_id: grant.id.clone(),
        });
    }
    let scope = grant.scope()?;
    for p in &request.target.paths {
        if !scope.allows(p) {
            return Ok(CapabilityCheck::PathOutOfScope {
                grant_id: grant.id.clone(),
                path: p.clone(),
            });
        }
    }
    Ok(CapabilityCheck::Allowed {
        grant_id: grant.id.clone(),
        requires_approval: grant.requires_approval,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operation::{Actor, OperationTarget};
    use crate::policy::Policy;

    fn policy() -> Policy {
        Policy::from_toml_str(
            r#"
schema_version = 1
[enforcer]
name = "agent-enforcer"
version = "1"
[agents.owner]
kind = "owner"
[agents.worker]
kind = "worker"
[[capabilities]]
id = "src-write"
agent = "worker"
operations = ["fs.write"]
paths = ["src/**"]
repositories = ["mao2009/agent-enforcer-rs"]
"#,
        )
        .unwrap()
    }

    fn req(path: &str, repo: &str) -> OperationRequest {
        OperationRequest {
            schema_version: 1,
            operation: "fs.write".into(),
            actor: Actor {
                agent_id: "worker".into(),
                session_id: "s".into(),
                task_id: None,
            },
            target: OperationTarget {
                repository: Some(repo.into()),
                paths: vec![path.into()],
                head_sha: None,
                base_sha: None,
                branch: None,
                command: vec![],
                url: None,
            },
            requested_at: "2026-01-01T00:00:00Z".into(),
            justification: None,
            approval_id: None,
            nonce: None,
            metadata: Default::default(),
        }
    }

    #[test]
    fn matches_scope() {
        let p = policy();
        let now = timeutil::parse("n", "2026-01-01T00:00:00Z").unwrap();
        assert!(
            check(&p, &req("src/a.rs", "mao2009/agent-enforcer-rs"), &[], now)
                .unwrap()
                .is_allowed()
        );
        assert!(matches!(
            check(&p, &req("docs/a.md", "mao2009/agent-enforcer-rs"), &[], now).unwrap(),
            CapabilityCheck::PathOutOfScope { .. }
        ));
        assert!(matches!(
            check(&p, &req("src/a.rs", "other/repo"), &[], now).unwrap(),
            CapabilityCheck::RepositoryOutOfScope { .. }
        ));
    }
}
