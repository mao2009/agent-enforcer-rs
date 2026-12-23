//! Read-only git adapter.
//!
//! Only fixed git commands are run, with argv (never a shell). The adapter
//! never writes: no checkout, fetch, commit, reset or push.

use std::path::Path;
use std::process::Command;

use agent_enforcer_core::detection::{ChangeSet, ChangeStatus, ChangedFile, EvidenceSource};
use agent_enforcer_core::error::{EnforcerError, Result};
use agent_enforcer_core::ids::CommitSha;

pub const MAX_DIFF_FILES: usize = 2_000;
pub const MAX_LINES_PER_FILE: usize = 4_000;

fn git(repo: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .map_err(|e| EnforcerError::State(format!("cannot run git: {e}")))?;
    if !out.status.success() {
        return Err(EnforcerError::State(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    String::from_utf8(out.stdout)
        .map_err(|e| EnforcerError::State(format!("git output is not UTF-8: {e}")))
}

fn git_raw(repo: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .map_err(|e| EnforcerError::State(format!("cannot run git: {e}")))?;
    if !out.status.success() {
        return Err(EnforcerError::State(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(out.stdout)
}

pub fn head_sha(repo: &Path) -> Result<CommitSha> {
    let s = git(repo, &["rev-parse", "--verify", "HEAD^{commit}"])?;
    CommitSha::parse(s.trim())
}

pub fn current_branch(repo: &Path) -> Result<String> {
    Ok(git(repo, &["rev-parse", "--abbrev-ref", "HEAD"])?
        .trim()
        .to_string())
}

pub fn is_git_repo(repo: &Path) -> bool {
    git(repo, &["rev-parse", "--is-inside-work-tree"])
        .map(|s| s.trim() == "true")
        .unwrap_or(false)
}

/// Parse `origin` into `owner/repo` for GitHub URLs. Other hosts return the
/// host-qualified name or None.
pub fn origin_repository(repo: &Path) -> Result<Option<String>> {
    let url = match git(repo, &["remote", "get-url", "origin"]) {
        Ok(u) => u.trim().to_string(),
        Err(_) => return Ok(None),
    };
    Ok(parse_repository_url(&url))
}

pub fn parse_repository_url(url: &str) -> Option<String> {
    let url = url.trim().trim_end_matches(".git");
    if let Some(rest) = url.strip_prefix("https://github.com/") {
        return Some(rest.to_string());
    }
    if let Some(rest) = url.strip_prefix("http://github.com/") {
        return Some(rest.to_string());
    }
    if let Some(rest) = url.strip_prefix("git@github.com:") {
        return Some(rest.to_string());
    }
    if let Some(rest) = url.strip_prefix("ssh://git@github.com/") {
        return Some(rest.to_string());
    }
    None
}

/// Observed change set between two commits.
pub fn changed_files(repo: &Path, base: &CommitSha, head: &CommitSha) -> Result<ChangeSet> {
    let name_status = git_raw(
        repo,
        &[
            "diff",
            "--name-status",
            "-z",
            "--no-renames",
            base.as_str(),
            head.as_str(),
            "--",
        ],
    )?;
    let diff = git_raw(
        repo,
        &[
            "diff",
            "--no-color",
            "--no-ext-diff",
            "-U0",
            base.as_str(),
            head.as_str(),
            "--",
        ],
    )?;
    Ok(ChangeSet {
        repository: origin_repository(repo)?,
        base_sha: Some(base.clone()),
        head_sha: Some(head.clone()),
        source: EvidenceSource::Observed,
        files: parse_changes(&name_status, &String::from_utf8_lossy(&diff)),
    })
}

/// Observed change set of the index against HEAD (what a commit would record).
pub fn staged_changes(repo: &Path) -> Result<ChangeSet> {
    let head = head_sha(repo).ok();
    let base = head.as_ref().map(|h| h.as_str()).unwrap_or("HEAD");
    let name_status = git_raw(
        repo,
        &[
            "diff",
            "--cached",
            "--name-status",
            "-z",
            "--no-renames",
            base,
            "--",
        ],
    )?;
    let diff = git_raw(
        repo,
        &[
            "diff",
            "--cached",
            "--no-color",
            "--no-ext-diff",
            "-U0",
            base,
            "--",
        ],
    )?;
    Ok(ChangeSet {
        repository: origin_repository(repo)?,
        base_sha: head.clone(),
        head_sha: head,
        source: EvidenceSource::Observed,
        files: parse_changes(&name_status, &String::from_utf8_lossy(&diff)),
    })
}

fn parse_changes(name_status: &[u8], diff_text: &str) -> Vec<ChangedFile> {
    let mut files = Vec::new();
    let mut it = name_status.split(|b| *b == 0).filter(|s| !s.is_empty());
    while let Some(status) = it.next() {
        let Some(path) = it.next() else { break };
        let path = String::from_utf8_lossy(path).into_owned();
        let status = match status.first().copied() {
            Some(b'A') => ChangeStatus::Added,
            Some(b'D') => ChangeStatus::Deleted,
            Some(b'R') => ChangeStatus::Renamed,
            _ => ChangeStatus::Modified,
        };
        files.push(ChangedFile {
            path,
            status,
            added_lines: Vec::new(),
            removed_lines: Vec::new(),
            old_digest: None,
            new_digest: None,
        });
        if files.len() >= MAX_DIFF_FILES {
            break;
        }
    }
    let mut current: Option<String> = None;
    for line in diff_text.lines() {
        if let Some(rest) = line.strip_prefix("diff --git a/") {
            current = rest.split(" b/").nth(1).map(|s| s.to_string());
            continue;
        }
        let Some(path) = &current else { continue };
        if let Some(f) = files.iter_mut().find(|f| &f.path == path) {
            if line.starts_with('+') && !line.starts_with("+++") {
                if f.added_lines.len() < MAX_LINES_PER_FILE {
                    f.added_lines.push(line[1..].to_string());
                }
            } else if line.starts_with('-')
                && !line.starts_with("---")
                && f.removed_lines.len() < MAX_LINES_PER_FILE
            {
                f.removed_lines.push(line[1..].to_string());
            }
        }
    }
    files
}

/// Number of the named hooks that exist and are executable.
pub fn hooks_present(repo: &Path, names: &[&str]) -> usize {
    let dir = match git(repo, &["rev-parse", "--git-path", "hooks"]) {
        Ok(d) => {
            let p = Path::new(d.trim());
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                repo.join(p)
            }
        }
        Err(_) => repo.join(".git/hooks"),
    };
    names
        .iter()
        .filter(|n| {
            let p = dir.join(n);
            p.exists()
                && std::fs::metadata(&p)
                    .map(|m| {
                        use std::os::unix::fs::PermissionsExt;
                        m.permissions().mode() & 0o111 != 0
                    })
                    .unwrap_or(false)
        })
        .count()
}

pub fn worktree_dirty(repo: &Path) -> Result<bool> {
    Ok(!git(repo, &["status", "--porcelain"])?.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_github_urls() {
        assert_eq!(
            parse_repository_url("https://github.com/mao2009/agent-enforcer-rs.git"),
            Some("mao2009/agent-enforcer-rs".into())
        );
        assert_eq!(
            parse_repository_url("git@github.com:mao2009/agent-enforcer-rs.git"),
            Some("mao2009/agent-enforcer-rs".into())
        );
        assert_eq!(parse_repository_url("https://gitlab.com/a/b"), None);
    }

    #[test]
    fn reads_head_of_this_repo() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
        // The crate lives inside a git repository during development.
        if is_git_repo(repo) {
            let h = head_sha(repo).unwrap();
            assert!(h.as_str().len() >= 7);
        }
    }
}
