//! Trusted typed executor.
//!
//! The daemon is the only component permitted to mutate protected resources.
//! It never accepts a shell string or an arbitrary command: callers request
//! one of the typed operations below, and the executor validates the target
//! and performs exactly that operation. Anything not in this enum is rejected.

use std::fs;
use std::io::Write;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TrustedOperation {
    /// Write (create or replace) a single protected file with exact bytes.
    FsWrite {
        relative_path: String,
        content: Vec<u8>,
    },
    /// Remove a single protected file.
    FsDelete { relative_path: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionResult {
    pub ok: bool,
    pub operation: String,
    pub detail: String,
}

pub struct TrustedExecutor {
    root: PathBuf,
}

impl TrustedExecutor {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Execute a typed operation. The path is validated to stay within `root`
    /// and to not traverse symlinks; protected resources outside are unreachable.
    pub fn execute(&self, op: &TrustedOperation) -> ExecutionResult {
        match op {
            TrustedOperation::FsWrite {
                relative_path,
                content,
            } => self.fs_write(relative_path, content),
            TrustedOperation::FsDelete { relative_path } => self.fs_delete(relative_path),
        }
    }

    fn safe_join(&self, rel: &str) -> Result<PathBuf, String> {
        if rel.is_empty() || rel.starts_with('/') || rel.contains('\0') {
            return Err("invalid relative path".into());
        }
        // Reject traversal and any component that escapes.
        let mut out = self.root.clone();
        for comp in std::path::Path::new(rel).components() {
            match comp {
                std::path::Component::Normal(c) => out.push(c),
                _ => return Err("path traversal rejected".into()),
            }
        }
        // Symlink containment: if any existing ancestor is a symlink, refuse.
        let mut cur = self.root.clone();
        for comp in std::path::Path::new(rel).components() {
            if let std::path::Component::Normal(c) = comp {
                cur.push(c);
                if let Ok(meta) = fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() {
                        return Err("symlink component rejected".into());
                    }
                }
            }
        }
        Ok(out)
    }

    fn fs_write(&self, rel: &str, content: &[u8]) -> ExecutionResult {
        let path = match self.safe_join(rel) {
            Ok(p) => p,
            Err(e) => {
                return ExecutionResult {
                    ok: false,
                    operation: "fs.write".into(),
                    detail: e,
                }
            }
        };
        if let Some(parent) = path.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                return ExecutionResult {
                    ok: false,
                    operation: "fs.write".into(),
                    detail: format!("create_dir_all: {e}"),
                };
            }
        }
        match fs::File::create(&path) {
            Ok(mut f) => {
                if let Err(e) = f.write_all(content) {
                    return ExecutionResult {
                        ok: false,
                        operation: "fs.write".into(),
                        detail: format!("write: {e}"),
                    };
                }
                let _ = f.sync_all();
                ExecutionResult {
                    ok: true,
                    operation: "fs.write".into(),
                    detail: format!("wrote {} bytes to {}", content.len(), path.display()),
                }
            }
            Err(e) => ExecutionResult {
                ok: false,
                operation: "fs.write".into(),
                detail: format!("create: {e}"),
            },
        }
    }

    fn fs_delete(&self, rel: &str) -> ExecutionResult {
        let path = match self.safe_join(rel) {
            Ok(p) => p,
            Err(e) => {
                return ExecutionResult {
                    ok: false,
                    operation: "fs.delete".into(),
                    detail: e,
                }
            }
        };
        match fs::remove_file(&path) {
            Ok(()) => ExecutionResult {
                ok: true,
                operation: "fs.delete".into(),
                detail: format!("removed {}", path.display()),
            },
            Err(e) => ExecutionResult {
                ok: false,
                operation: "fs.delete".into(),
                detail: format!("remove: {e}"),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn write_and_delete_within_root() {
        let d = tempdir().unwrap();
        let ex = TrustedExecutor::new(d.path());
        let r = ex.execute(&TrustedOperation::FsWrite {
            relative_path: "a/b.txt".into(),
            content: b"hi".to_vec(),
        });
        assert!(r.ok);
        assert_eq!(
            std::fs::read_to_string(d.path().join("a/b.txt")).unwrap(),
            "hi"
        );
        let r = ex.execute(&TrustedOperation::FsDelete {
            relative_path: "a/b.txt".into(),
        });
        assert!(r.ok);
        assert!(!d.path().join("a/b.txt").exists());
    }

    #[test]
    fn traversal_rejected() {
        let d = tempdir().unwrap();
        let ex = TrustedExecutor::new(d.path());
        let r = ex.execute(&TrustedOperation::FsWrite {
            relative_path: "../escape.txt".into(),
            content: b"x".to_vec(),
        });
        assert!(!r.ok);
    }
}
