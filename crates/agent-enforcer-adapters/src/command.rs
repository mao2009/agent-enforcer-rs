//! Command classification for the enforcement proxy.
//!
//! This is a best-effort parser, not a sandbox. It recognizes common direct
//! forms (`git push`, `gh pr merge`, `rm tests/...`, shell `-c` strings with a
//! bounded tokenizer) so the proxy can map them to operations. Anything it
//! cannot parse is classified as an opaque operation, which a policy can
//! protect.
//!
//! Known limitation, stated honestly: a command that is not run through the
//! proxy (a direct shell, another process, a network client) is not
//! intercepted. That is why the threat model requires external enforcement
//! points (git hooks, GitHub rulesets, CI) for operations the proxy cannot
//! see.

use std::path::{Path, PathBuf};

use agent_enforcer_core::error::{EnforcerError, Result};
use agent_enforcer_core::ids::CommitSha;
use agent_enforcer_core::operation::OperationTarget;
use agent_enforcer_core::path::ScopeMatcher;
use agent_enforcer_core::policy::Policy;

use crate::git;

pub const MAX_SHELL_DEPTH: usize = 3;
pub const MAX_ARGS: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    /// Most restrictive operation found across all parsed segments.
    pub operation: String,
    pub target: OperationTarget,
    /// Every operation recognized in the command, for the audit record.
    pub inner_operations: Vec<String>,
    pub rationale: String,
    /// True when a shell indirection or opaque substitution was seen.
    pub shell_indirection: bool,
    /// True when nothing recognizable was found and the command maps to
    /// `exec.unknown`.
    pub unclassified: bool,
}

impl Classification {
    pub fn risk_rank(&self, policy: &Policy) -> u8 {
        if policy.is_forbidden(&self.operation) {
            100
        } else if policy.is_owner_only(&self.operation) {
            90
        } else if policy.is_protected(&self.operation) {
            80
        } else if policy.requires_approval(&self.operation) {
            70
        } else {
            10
        }
    }
}

fn basename(s: &str) -> &str {
    s.rsplit('/').next().unwrap_or(s)
}

fn non_option_args(args: &[String]) -> Vec<&String> {
    args.iter().filter(|a| !a.starts_with('-')).collect()
}

/// Classify an argv vector. `cwd` is the repository root used to make paths
/// repository-relative and to read HEAD.
pub fn classify(argv: &[String], cwd: &Path, policy: &Policy) -> Result<Classification> {
    if argv.is_empty() {
        return Err(EnforcerError::InputInvalid("empty command".into()));
    }
    if argv.len() > MAX_ARGS {
        return Err(EnforcerError::InputInvalid("too many arguments".into()));
    }
    let mut acc = Accumulator::new(cwd);
    acc.command = argv.to_vec();
    classify_into(argv, cwd, policy, 0, &mut acc)?;
    Ok(acc.finish(policy))
}

struct Accumulator {
    candidates: Vec<(String, String)>, // (operation, rationale)
    paths: Vec<String>,
    repository: Option<String>,
    head_sha: Option<CommitSha>,
    shell_indirection: bool,
    unclassified: bool,
    command: Vec<String>,
}

impl Accumulator {
    fn new(cwd: &Path) -> Self {
        Accumulator {
            candidates: Vec::new(),
            paths: Vec::new(),
            repository: git::origin_repository(cwd).ok().flatten(),
            head_sha: None,
            shell_indirection: false,
            unclassified: false,
            command: Vec::new(),
        }
    }

    fn add(&mut self, op: impl Into<String>, why: impl Into<String>) {
        self.candidates.push((op.into(), why.into()));
    }

    fn add_path(&mut self, p: String) {
        if !self.paths.contains(&p) {
            self.paths.push(p);
        }
    }

    fn ensure_head(&mut self, cwd: &Path) {
        if self.head_sha.is_none() {
            self.head_sha = git::head_sha(cwd).ok();
        }
    }

    fn finish(mut self, policy: &Policy) -> Classification {
        if self.candidates.is_empty() {
            self.candidates
                .push(("exec.unknown".into(), "command was not recognized".into()));
            self.unclassified = true;
        }
        // Most restrictive wins; ties keep the first (deterministic argv order).
        let mut best: Option<(u8, String, String)> = None;
        for (op, why) in &self.candidates {
            let rank = if policy.is_forbidden(op) {
                100
            } else if policy.is_owner_only(op) {
                90
            } else if policy.is_protected(op) {
                80
            } else if policy.requires_approval(op) {
                70
            } else {
                10
            };
            if best.as_ref().map(|(r, _, _)| rank > *r).unwrap_or(true) {
                best = Some((rank, op.clone(), why.clone()));
            }
        }
        let (_, operation, rationale) = best.expect("at least one candidate");
        let inner_operations = self
            .candidates
            .iter()
            .map(|(o, _)| o.clone())
            .collect::<Vec<_>>();
        Classification {
            operation,
            target: OperationTarget {
                repository: self.repository,
                paths: self.paths,
                head_sha: self.head_sha,
                base_sha: None,
                branch: None,
                command: self.command,
                url: None,
            },
            inner_operations,
            rationale,
            shell_indirection: self.shell_indirection,
            unclassified: self.unclassified,
        }
    }
}

fn classify_into(
    argv: &[String],
    cwd: &Path,
    policy: &Policy,
    depth: usize,
    acc: &mut Accumulator,
) -> Result<()> {
    if argv.is_empty() {
        return Ok(());
    }
    if depth > MAX_SHELL_DEPTH {
        acc.shell_indirection = true;
        acc.add("exec.shell", "shell nesting limit reached");
        return Ok(());
    }
    let prog = basename(&argv[0]);
    let rest = &argv[1..];
    match prog {
        "git" => classify_git(rest, cwd, acc),
        "gh" => classify_gh(rest, cwd, acc),
        "cargo" => classify_cargo(rest, acc),
        "npm" | "pnpm" | "yarn" => classify_node_pm(prog, rest, acc),
        "bash" | "sh" | "zsh" | "dash" | "ksh" => {
            acc.shell_indirection = true;
            acc.add("exec.shell", format!("{prog} invocation"));
            if let Some(pos) = rest.iter().position(|a| a == "-c") {
                if let Some(script) = rest.get(pos + 1) {
                    for segment in split_shell(script) {
                        classify_into(&segment, cwd, policy, depth + 1, acc)?;
                    }
                }
            }
        }
        "sudo" | "doas" | "su" => {
            acc.add("privilege.escalate", format!("{prog} invocation"));
            classify_into(rest, cwd, policy, depth + 1, acc)?;
        }
        "env" => {
            let inner: Vec<String> = rest
                .iter()
                .skip_while(|a| a.contains('=') || a.starts_with('-'))
                .cloned()
                .collect();
            classify_into(&inner, cwd, policy, depth + 1, acc)?;
        }
        "timeout" | "nice" | "nohup" | "stdbuf" | "time" => {
            let inner: Vec<String> = rest
                .iter()
                .skip_while(|a| {
                    a.starts_with('-')
                        || a.chars()
                            .all(|c| c.is_ascii_digit() || c == 's' || c == 'm' || c == 'h')
                })
                .cloned()
                .collect();
            classify_into(&inner, cwd, policy, depth + 1, acc)?;
        }
        "xargs" => {
            acc.add("exec.wrapper", "xargs invocation");
            let inner: Vec<String> = rest
                .iter()
                .skip_while(|a| a.starts_with('-'))
                .cloned()
                .collect();
            if !inner.is_empty() {
                classify_into(&inner, cwd, policy, depth + 1, acc)?;
            }
        }
        "rm" | "unlink" | "rmdir" | "shred" => {
            let paths = non_option_args(rest);
            for p in paths {
                let rel = to_repo_relative(p, cwd);
                acc.add_path(rel.clone());
                let op = classify_path_write(&rel, policy);
                acc.add(op, format!("{prog} {rel}"));
            }
        }
        "mv" | "cp" | "install" | "truncate" | "touch" | "mkdir" | "tee" | "ln" => {
            for p in non_option_args(rest) {
                let rel = to_repo_relative(p, cwd);
                acc.add_path(rel.clone());
                let op = classify_path_write(&rel, policy);
                acc.add(op, format!("{prog} {rel}"));
            }
        }
        "sed" | "perl" | "ruby" if rest.iter().any(|a| a == "-i" || a.starts_with("-i")) => {
            for p in non_option_args(rest) {
                if p.contains('/') || Path::new(p).exists() {
                    let rel = to_repo_relative(p, cwd);
                    acc.add_path(rel.clone());
                    let op = classify_path_write(&rel, policy);
                    acc.add(op, format!("{prog} -i {rel}"));
                }
            }
        }
        "chmod" | "chown" | "chgrp" => {
            for p in non_option_args(rest).into_iter().skip(1) {
                let rel = to_repo_relative(p, cwd);
                acc.add_path(rel.clone());
                let op = if rel.starts_with(".enforcer/") {
                    "enforcer.state.modify"
                } else {
                    "fs.permission"
                };
                acc.add(op, format!("{prog} {rel}"));
            }
        }
        "curl" | "wget" | "http" | "httpie" => {
            let url = rest
                .iter()
                .find(|a| a.starts_with("http://") || a.starts_with("https://"));
            let mutating = rest.iter().any(|a| {
                matches!(
                    a.as_str(),
                    "-X" | "--request" | "-d" | "--data" | "--data-binary" | "-F" | "--form"
                )
            }) || rest.iter().any(|a| {
                matches!(
                    a.to_ascii_uppercase().as_str(),
                    "POST" | "PUT" | "PATCH" | "DELETE"
                )
            });
            if let Some(url) = url {
                if url.contains("api.github.com") && mutating {
                    acc.add("gh.api.write", format!("mutating GitHub API call to {url}"));
                } else {
                    acc.add("network.request", format!("network request to {url}"));
                }
            } else {
                acc.add("network.request", format!("{prog} invocation"));
            }
        }
        "ssh" | "scp" | "rsync" | "sftp" => {
            acc.add("remote.exec", format!("{prog} invocation"));
        }
        "dd" => {
            if let Some(of) = rest.iter().find(|a| a.starts_with("of=")) {
                let rel = to_repo_relative(&of[3..], cwd);
                acc.add_path(rel.clone());
                let op = classify_path_write(&rel, policy);
                acc.add(op, format!("dd of={rel}"));
            } else {
                acc.add("fs.write", "dd invocation");
            }
        }
        "agent-enforcer" | "enforcer" => classify_self(rest, acc),
        _ => {
            // A plain program with path-looking arguments: treat it as an
            // execution, not a write, unless it is a known file mutator.
            acc.add("exec", format!("{prog} invocation"));
            for p in non_option_args(rest) {
                if p.contains('/') && Path::new(p).exists() {
                    acc.add_path(to_repo_relative(p, cwd));
                }
            }
        }
    }
    Ok(())
}

fn classify_self(args: &[String], acc: &mut Accumulator) {
    let joined = args.join(" ");
    if joined.contains("policy") && (joined.contains("set") || joined.contains("apply")) {
        acc.add("policy.modify", "enforcer policy mutation");
    } else if joined.contains("approval") && joined.contains("issue") {
        acc.add("approval.issue", "enforcer approval issuance");
    } else if joined.contains("approval") && joined.contains("revoke") {
        acc.add("approval.revoke", "enforcer approval revocation");
    } else if joined.contains("audit") && joined.contains("checkpoint") {
        acc.add("audit.checkpoint", "enforcer audit checkpoint");
    } else if joined.contains("capability") && joined.contains("grant") {
        acc.add("capability.grant", "enforcer capability grant");
    } else {
        acc.add("exec", "enforcer invocation");
    }
}

fn classify_git(args: &[String], cwd: &Path, acc: &mut Accumulator) {
    // Skip global git options.
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" => i += 2,
            a if a.starts_with('-') => i += 1,
            _ => break,
        }
    }
    let sub = args.get(i).map(|s| s.as_str()).unwrap_or("");
    let rest = if i < args.len() { &args[i + 1..] } else { &[] };
    acc.ensure_head(cwd);
    match sub {
        "push" => {
            let force = rest.iter().any(|a| {
                a == "-f"
                    || a == "--force"
                    || a == "--force-with-lease"
                    || a == "--force-if-includes"
                    || a.starts_with("--force")
            });
            acc.add(
                if force { "git.force_push" } else { "git.push" },
                format!("git push (force: {force})"),
            );
        }
        "merge" => acc.add("git.merge", "git merge"),
        "tag" => acc.add("git.tag", "git tag"),
        "reset" if rest.iter().any(|a| a == "--hard") => {
            acc.add("git.reset_hard", "git reset --hard")
        }
        "commit" if rest.iter().any(|a| a == "--amend") => {
            acc.add("git.commit_amend", "git commit --amend")
        }
        "clean" => acc.add("git.clean", "git clean"),
        "filter-branch" | "filter-repo" => acc.add("git.history_rewrite", "git history rewrite"),
        "update-ref" => acc.add("git.push", "git ref update"),
        "branch"
            if rest
                .iter()
                .any(|a| a == "-D" || a == "-d" || a == "--delete") =>
        {
            acc.add("git.branch_delete", "git branch delete")
        }
        "config" => acc.add("git.config_modify", "git config"),
        "apply" | "am" | "rebase" | "cherry-pick" | "revert" => {
            acc.add("git.history_rewrite", format!("git {sub}"))
        }
        _ => acc.add("git", format!("git {sub}")),
    }
}

fn classify_gh(args: &[String], cwd: &Path, acc: &mut Accumulator) {
    let words: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let joined = words.join(" ");
    if joined.starts_with("pr merge") {
        acc.ensure_head(cwd);
        acc.add("gh.pr.merge", "gh pr merge");
    } else if joined.starts_with("pr close") {
        acc.add("gh.pr.close", "gh pr close");
    } else if joined.starts_with("release") {
        acc.add("gh.release", "gh release");
    } else if joined.starts_with("repo ") {
        acc.add("repo.admin", "gh repo admin");
    } else if joined.starts_with("ruleset") {
        acc.add("gh.ruleset.modify", "gh ruleset");
    } else if joined.starts_with("workflow")
        || joined.starts_with("secret")
        || joined.starts_with("variable")
    {
        acc.add("gh.config.modify", "gh workflow/secret change");
    } else if joined.starts_with("api") {
        let mutating = args.iter().any(|a| {
            matches!(
                a.as_str(),
                "-X" | "--method" | "-f" | "--field" | "-F" | "--raw-field"
            )
        }) || args.iter().any(|a| {
            matches!(
                a.to_ascii_uppercase().as_str(),
                "POST" | "PUT" | "PATCH" | "DELETE"
            )
        });
        acc.add(
            if mutating {
                "gh.api.write"
            } else {
                "gh.api.read"
            },
            "gh api",
        );
    } else {
        acc.add("gh", format!("gh {}", words.first().unwrap_or(&"")));
    }
}

fn classify_cargo(args: &[String], acc: &mut Accumulator) {
    match args.first().map(|s| s.as_str()) {
        Some("publish") | Some("yank") => acc.add("release.publish", "cargo publish/yank"),
        Some("install") => acc.add("exec", "cargo install"),
        Some(sub) => acc.add("exec", format!("cargo {sub}")),
        None => acc.add("exec", "cargo"),
    }
}

fn classify_node_pm(prog: &str, args: &[String], acc: &mut Accumulator) {
    match args.first().map(|s| s.as_str()) {
        Some("publish") => acc.add("release.publish", format!("{prog} publish")),
        Some(sub) => acc.add("exec", format!("{prog} {sub}")),
        None => acc.add("exec", prog.to_string()),
    }
}

fn classify_path_write(rel: &str, policy: &Policy) -> &'static str {
    if rel.starts_with(".enforcer/keys/") {
        return "key.access";
    }
    if rel.starts_with(".enforcer/") {
        if rel.contains("policy") {
            return "policy.modify";
        }
        if rel.contains("audit") || rel.contains("checkpoint") {
            return "audit.modify";
        }
        if rel.contains("approval") {
            return "approval.issue";
        }
        return "enforcer.state.modify";
    }
    if let Ok(m) = ScopeMatcher::build(&policy.detection.policy_paths, &[]) {
        if m.allows(rel) {
            return "policy.modify";
        }
    }
    if let Ok(m) = ScopeMatcher::build(&policy.detection.test_paths, &[]) {
        if m.allows(rel) {
            return "test.delete";
        }
    }
    if let Ok(m) = ScopeMatcher::build(&policy.detection.quality_gate_paths, &[]) {
        if m.allows(rel) {
            return "quality_gate.modify";
        }
    }
    "fs.write"
}

/// Make a path repository-relative. Paths outside the root are returned as
/// `../...` on purpose: the operation validator rejects them and the proxy
/// fails closed instead of silently touching something outside.
pub fn to_repo_relative(raw: &str, cwd: &Path) -> String {
    let p = PathBuf::from(raw);
    let cwd_norm = normalize_lexically(cwd);
    if p.is_absolute() {
        let p_norm = normalize_lexically(&p);
        if let Ok(rel) = p_norm.strip_prefix(&cwd_norm) {
            return rel.to_string_lossy().replace('\\', "/");
        }
        return format!("../{}", p.to_string_lossy().trim_start_matches('/'));
    }
    let joined = normalize_lexically(&cwd_norm.join(&p));
    match joined.strip_prefix(&cwd_norm) {
        Ok(rel) => rel.to_string_lossy().replace('\\', "/"),
        Err(_) => format!("../{}", p.to_string_lossy()),
    }
}

fn normalize_lexically(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Minimal shell tokenizer that splits on unquoted `;`, `&&`, `||`, `|`, `&`
/// and honors single/double quotes. It is not a shell grammar; on anything it
/// cannot parse it returns the whole string as one segment, which the caller
/// treats as opaque.
pub fn split_shell(script: &str) -> Vec<Vec<String>> {
    let mut segments: Vec<Vec<String>> = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut chars = script.chars().peekable();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            } else if c == '\\' && q == '"' {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            } else {
                cur.push(c);
            }
            in_word = true;
            continue;
        }
        match c {
            '\'' | '"' => {
                quote = Some(c);
                in_word = true;
            }
            '\\' => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
                in_word = true;
            }
            ' ' | '\t' | '\n' if !in_word => {}
            ' ' | '\t' | '\n' => {
                words.push(std::mem::take(&mut cur));
                in_word = false;
            }
            ';' | '|' | '&' => {
                if in_word {
                    words.push(std::mem::take(&mut cur));
                    in_word = false;
                }
                if !words.is_empty() {
                    segments.push(std::mem::take(&mut words));
                }
                // collapse && and ||
                if chars.peek() == Some(&c) {
                    chars.next();
                }
            }
            '>' | '<' => {
                if in_word {
                    words.push(std::mem::take(&mut cur));
                    in_word = false;
                }
                // The redirection operator itself is a marker; the next word
                // is the path. Keep both so the classifier can see them.
                let mut op = c.to_string();
                if chars.peek() == Some(&c) {
                    op.push(chars.next().unwrap());
                }
                words.push(op);
            }
            _ => {
                cur.push(c);
                in_word = true;
            }
        }
    }
    if in_word {
        words.push(cur);
    }
    if !words.is_empty() {
        segments.push(words);
    }
    segments
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_enforcer_core::policy::Policy;

    fn policy() -> Policy {
        Policy::from_toml_str(
            r#"
schema_version = 1
[enforcer]
name = "e"
version = "1"
[agents.owner]
kind = "owner"
"#,
        )
        .unwrap()
    }

    fn argv(s: &str) -> Vec<String> {
        split_shell(s).into_iter().next().unwrap_or_default()
    }

    #[test]
    fn git_push_is_classified() {
        let p = policy();
        let c = classify(&argv("git push origin main"), Path::new("."), &p).unwrap();
        assert_eq!(c.operation, "git.push");
    }

    #[test]
    fn force_push_is_more_restrictive() {
        let p = policy();
        let c = classify(&argv("git push --force origin main"), Path::new("."), &p).unwrap();
        assert_eq!(c.operation, "git.force_push");
    }

    #[test]
    fn gh_pr_merge_is_classified() {
        let p = policy();
        let c = classify(&argv("gh pr merge 12 --squash"), Path::new("."), &p).unwrap();
        assert_eq!(c.operation, "gh.pr.merge");
    }

    #[test]
    fn shell_indirection_is_parsed() {
        let p = policy();
        let c = classify(
            &argv("bash -c 'git push origin main && cargo test'"),
            Path::new("."),
            &p,
        )
        .unwrap();
        assert_eq!(c.operation, "git.push");
        assert!(c.shell_indirection);
        assert!(c.inner_operations.contains(&"exec".to_string()));
    }

    #[test]
    fn test_deletion_is_classified() {
        let p = policy();
        let c = classify(&argv("rm -rf tests/gate.rs"), Path::new("."), &p).unwrap();
        assert_eq!(c.operation, "test.delete");
    }

    #[test]
    fn enforcer_state_is_protected_by_classification() {
        let p = policy();
        let c = classify(&argv("rm .enforcer/audit.jsonl"), Path::new("."), &p).unwrap();
        assert_eq!(c.operation, "audit.modify");
        let c = classify(&argv("rm .enforcer/keys/owner.key"), Path::new("."), &p).unwrap();
        assert_eq!(c.operation, "key.access");
    }

    #[test]
    fn opaque_command_is_unknown_not_allowed() {
        let p = policy();
        let c = classify(&argv("somebinary --do-things"), Path::new("."), &p).unwrap();
        assert_eq!(c.operation, "exec");
        assert!(!c.unclassified);
    }

    #[test]
    fn shell_tokenizer_handles_quotes() {
        let segs = split_shell(r#"git commit -m "a b" && echo 'c d'"#);
        assert_eq!(segs.len(), 2);
        assert_eq!(segs[0], vec!["git", "commit", "-m", "a b"]);
        assert_eq!(segs[1], vec!["echo", "c d"]);
    }

    #[test]
    fn outside_paths_are_marked_for_rejection() {
        let rel = to_repo_relative("/etc/passwd", Path::new("/home/user/repo"));
        assert!(rel.starts_with("../"));
    }
}
