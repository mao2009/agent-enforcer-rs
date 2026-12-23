//! Adapters that observe the environment for agent-enforcer:
//! read-only git inspection and command classification.

pub mod command;
pub mod git;

pub use command::{classify, split_shell, Classification};
pub use git::{
    changed_files, current_branch, head_sha, hooks_present, is_git_repo, origin_repository,
    parse_repository_url, staged_changes, worktree_dirty,
};
