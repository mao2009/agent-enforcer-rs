//! Repository-relative path validation, glob scoping and symlink containment.
//!
//! A path is only ever a repository-relative POSIX path. Absolute paths,
//! `..`, backslashes, NUL and control characters are rejected. Scope checks
//! are not enough on their own: when a path is used for I/O, containment is
//! checked on the resolved (canonicalized) filesystem path.

use std::path::{Component, Path, PathBuf};

use globset::{Glob, GlobSet, GlobSetBuilder};

use crate::error::{EnforcerError, Result};

pub const MAX_PATH_LEN: usize = 4096;

/// Validate a repository-relative path. Returns a normalized owned string
/// (no leading `./`, no duplicate separators, no trailing separator).
pub fn validate_repo_relative(path: &str) -> Result<String> {
    if path.is_empty() {
        return Err(EnforcerError::InputInvalid("path is empty".into()));
    }
    if path.len() > MAX_PATH_LEN {
        return Err(EnforcerError::InputInvalid(format!(
            "path exceeds {MAX_PATH_LEN} bytes"
        )));
    }
    if path.contains('\0') || path.chars().any(|c| c.is_control()) {
        return Err(EnforcerError::InputInvalid(
            "path contains NUL or control characters".into(),
        ));
    }
    if path.contains('\\') {
        return Err(EnforcerError::InputInvalid(
            "path contains a backslash; use POSIX separators".into(),
        ));
    }
    let p = Path::new(path);
    if p.is_absolute() {
        return Err(EnforcerError::InputInvalid(
            "path must be repository-relative, not absolute".into(),
        ));
    }
    for c in p.components() {
        match c {
            Component::Normal(_) => {}
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(EnforcerError::InputInvalid(
                    "path must not contain '..'".into(),
                ))
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(EnforcerError::InputInvalid(
                    "path must be repository-relative".into(),
                ))
            }
        }
    }
    let normalized = p
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/");
    if normalized.is_empty() {
        return Err(EnforcerError::InputInvalid("path is empty".into()));
    }
    Ok(normalized)
}

/// A compiled set of include/exclude globs.
#[derive(Debug, Clone)]
pub struct ScopeMatcher {
    allowed: GlobSet,
    forbidden: GlobSet,
}

impl ScopeMatcher {
    pub fn build(allowed: &[String], forbidden: &[String]) -> Result<Self> {
        Ok(ScopeMatcher {
            allowed: compile(allowed)?,
            forbidden: compile(forbidden)?,
        })
    }

    pub fn allow_all() -> Self {
        ScopeMatcher {
            allowed: GlobSet::empty(),
            forbidden: GlobSet::empty(),
        }
    }

    pub fn allows(&self, path: &str) -> bool {
        if self.forbidden.is_match(path) {
            return false;
        }
        if self.allowed.is_empty() {
            return true;
        }
        self.allowed.is_match(path)
    }

    pub fn is_forbidden(&self, path: &str) -> bool {
        self.forbidden.is_match(path)
    }

    pub fn allowed_globs(&self) -> &GlobSet {
        &self.allowed
    }

    pub fn forbidden_globs(&self) -> &GlobSet {
        &self.forbidden
    }
}

fn compile(patterns: &[String]) -> Result<GlobSet> {
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        let glob = Glob::new(p)
            .map_err(|e| EnforcerError::PolicyInvalid(format!("invalid glob {p:?}: {e}")))?;
        b.add(glob);
    }
    b.build()
        .map_err(|e| EnforcerError::PolicyInvalid(format!("glob set: {e}")))
}

/// Resolve `rel` under `root`, refusing any symlink escape.
///
/// - `root` must exist and is canonicalized.
/// - The nearest existing ancestor of the target is canonicalized and must be
///   inside the canonical root.
/// - The final path, if it exists, must also canonicalize inside the root.
pub fn resolve_within_root(root: &Path, rel: &str) -> Result<PathBuf> {
    let rel = validate_repo_relative(rel)?;
    let root_canon = root.canonicalize().map_err(|e| {
        EnforcerError::InputInvalid(format!("root {} cannot be resolved: {e}", root.display()))
    })?;

    let mut existing = root_canon.clone();
    let mut missing: Vec<String> = Vec::new();
    for comp in rel.split('/') {
        let candidate = existing.join(comp);
        if candidate.symlink_metadata().is_ok() {
            existing = candidate;
        } else {
            missing.push(comp.to_string());
            // Remaining components cannot exist if a parent does not.
            // Continue collecting but stop probing.
            continue;
        }
        if !missing.is_empty() {
            missing.push(comp.to_string());
        }
    }
    let ancestor_canon = existing.canonicalize().map_err(|e| {
        EnforcerError::InputInvalid(format!(
            "path {} cannot be resolved: {e}",
            existing.display()
        ))
    })?;
    if !ancestor_canon.starts_with(&root_canon) {
        return Err(EnforcerError::InputInvalid(format!(
            "path {rel:?} escapes the repository root via a symlink"
        )));
    }
    let mut resolved = ancestor_canon;
    for m in missing {
        resolved.push(m);
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn rejects_unsafe_paths() {
        for p in [
            "",
            "/etc/passwd",
            "../x",
            "a/../../b",
            "a\\b",
            "a\0b",
            "a\nb",
        ] {
            assert!(
                validate_repo_relative(p).is_err(),
                "{p:?} should be rejected"
            );
        }
        assert_eq!(validate_repo_relative("./a/b").unwrap(), "a/b");
        assert_eq!(validate_repo_relative("a//b/").unwrap(), "a/b");
    }

    #[test]
    fn scope_matching() {
        let m = ScopeMatcher::build(
            &["src/**".into(), "tests/**".into()],
            &["src/secrets/**".into()],
        )
        .unwrap();
        assert!(m.allows("src/lib.rs"));
        assert!(m.allows("src/a/b.rs"));
        assert!(!m.allows("src/secrets/key"));
        assert!(!m.allows("docs/readme.md"));
        // `*` does not cross a separator with literal_separator settings.
        assert!(!m.allows("src"));
    }

    #[test]
    fn symlink_escape_is_rejected() {
        let tmp = std::env::temp_dir().join(format!("enforcer-path-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("root")).unwrap();
        fs::create_dir_all(tmp.join("outside")).unwrap();
        fs::write(tmp.join("outside/secret"), b"x").unwrap();
        std::os::unix::fs::symlink(tmp.join("outside"), tmp.join("root/link")).unwrap();

        assert!(resolve_within_root(&tmp.join("root"), "link/secret").is_err());
        assert!(resolve_within_root(&tmp.join("root"), "ok/new/file").is_ok());
        let _ = fs::remove_dir_all(&tmp);
    }
}
