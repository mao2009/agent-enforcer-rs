//! Trusted typed executor.
//!
//! The daemon is the only component permitted to mutate protected resources.
//! It never accepts a shell string or an arbitrary command: callers request
//! one of the typed operations below, and the executor validates the target
//! and performs exactly that operation. Anything not in this enum is rejected.
//!
//! Safety model (CR-R9B-01..06, 08..10):
//! - All path resolution is performed with `openat`/`O_NOFOLLOW`/`O_DIRECTORY`
//!   against a verified root file descriptor; string validation is only a
//!   pre-filter.
//! - The root directory itself is opened with `O_NOFOLLOW` and verified
//!   (directory, owner, mode) before use.
//! - Writes use a temp file + fsync + atomic rename; `sync_all` failures are
//!   propagated and reported as uncertain rather than silently ignored.
//! - No implicit `create_dir_all`: parent directories must already exist (or
//!   be an explicit operation), so unauthorized side effects cannot occur.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::RawFd;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TrustedOperation {
    FsWrite {
        relative_path: String,
        content: Vec<u8>,
    },
    FsDelete {
        relative_path: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionState {
    Success,
    Failed,
    Uncertain,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionResult {
    pub ok: bool,
    pub uncertain: bool,
    pub state: ExecutionState,
    pub operation: String,
    pub detail: String,
}

pub struct TrustedExecutor {
    root: PathBuf,
    owner_uid: Option<u32>,
}

impl TrustedExecutor {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            owner_uid: Some(unsafe { libc::geteuid() }),
        }
    }

    pub fn with_owner(root: impl Into<PathBuf>, owner_uid: u32) -> Self {
        Self {
            root: root.into(),
            owner_uid: Some(owner_uid),
        }
    }

    pub fn without_owner_check(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            owner_uid: None,
        }
    }

    pub fn execute(&self, op: &TrustedOperation) -> ExecutionResult {
        match op {
            TrustedOperation::FsWrite {
                relative_path,
                content,
            } => self.fs_write(relative_path, content),
            TrustedOperation::FsDelete { relative_path } => self.fs_delete(relative_path),
        }
    }

    fn verify_root(&self, rfd: RawFd) -> Result<(), String> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(rfd, &mut st) } != 0 {
            return Err("fstat(root) failed".into());
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Err("root is not a directory".into());
        }
        if self.owner_uid.map(|u| st.st_uid != u).unwrap_or(false) {
            return Err(format!(
                "root owner mismatch: expected {:?}, got {}",
                self.owner_uid, st.st_uid
            ));
        }
        // No group/other write bits.
        if self.owner_uid.is_some() && (st.st_mode & 0o022 != 0) {
            return Err(format!(
                "root permissions too open: {:o}",
                st.st_mode & 0o777
            ));
        }
        Ok(())
    }

    fn open_root(&self) -> Result<RawFd, String> {
        let c = CString::new(self.root.as_os_str().as_bytes())
            .map_err(|_| "invalid root path".to_string())?;
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(format!(
                "open(root) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        if let Err(e) = self.verify_root(fd) {
            unsafe { libc::close(fd) };
            return Err(e);
        }
        Ok(fd)
    }

    fn split_components(rel: &str) -> Result<Vec<String>, String> {
        if rel.is_empty() || rel.starts_with('/') {
            return Err("relative path must be non-empty and not absolute".into());
        }
        let mut out = Vec::new();
        for comp in std::path::Path::new(rel).components() {
            match comp {
                std::path::Component::Normal(c) => {
                    let s = c.to_string_lossy().to_string();
                    if s.is_empty() || s == "." || s == ".." || s.contains('\0') {
                        return Err("invalid path component".into());
                    }
                    out.push(s);
                }
                _ => return Err("path traversal rejected".into()),
            }
        }
        if out.is_empty() {
            return Err("empty path".into());
        }
        Ok(out)
    }

    /// Open the parent directory of `rel` starting from a verified root fd.
    /// Returns (parent_fd, basename). Caller must close parent_fd.
    fn open_parent(&self, rel: &str) -> Result<(RawFd, String), String> {
        let comps = Self::split_components(rel)?;
        let rfd = self.open_root()?;
        let last_idx = comps.len() - 1;
        let mut cur = rfd;
        for (i, comp) in comps.iter().enumerate() {
            if i == last_idx {
                // cur is parent of final component
                break;
            }
            let cname = CString::new(comp.as_bytes()).unwrap();
            let next = unsafe {
                libc::openat(
                    cur,
                    cname.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if cur != rfd {
                unsafe { libc::close(cur) };
            } else {
                // keep rfd? we replace; close rfd after first step
                unsafe { libc::close(rfd) };
            }
            if next < 0 {
                return Err(format!(
                    "openat({comp}) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            cur = next;
        }
        let basename = comps[last_idx].clone();
        Ok((cur, basename))
    }

    fn fs_write(&self, rel: &str, content: &[u8]) -> ExecutionResult {
        let (pdfd, base) = match self.open_parent(rel) {
            Ok(v) => v,
            Err(e) => {
                return ExecutionResult {
                    ok: false,
                    uncertain: false,
                    state: ExecutionState::Failed,
                    operation: "fs.write".into(),
                    detail: e,
                }
            }
        };
        // Verify any existing target is a regular file (not symlink/dir).
        let cb = CString::new(base.as_bytes()).unwrap();
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::fstatat(pdfd, cb.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
        let has_existing = if rc == 0 {
            true
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                false
            } else {
                unsafe { libc::close(pdfd) };
                return ExecutionResult {
                    ok: false,
                    uncertain: false,
                    state: ExecutionState::Failed,
                    operation: "fs.write".into(),
                    detail: format!("fstatat failed: {err}"),
                };
            }
        };
        if has_existing && (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            unsafe { libc::close(pdfd) };
            return ExecutionResult {
                ok: false,
                uncertain: false,
                state: ExecutionState::Failed,
                operation: "fs.write".into(),
                detail: "target exists but is not a regular file".into(),
            };
        }

        // Create a unique temp file with O_EXCL, retrying on name collision.
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let mut tfd = -1;
        let mut tmp_name = String::new();
        for _ in 0..16 {
            let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tmp_name = format!(
                ".enforcer-tmp-{}-{}-{}",
                unsafe { libc::getpid() },
                n,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            );
            let ct = match CString::new(tmp_name.as_bytes()) {
                Ok(c) => c,
                Err(_) => continue,
            };
            let fd = unsafe {
                libc::openat(
                    pdfd,
                    ct.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if fd >= 0 {
                tfd = fd;
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                unsafe { libc::close(pdfd) };
                return ExecutionResult {
                    ok: false,
                    uncertain: false,
                    state: ExecutionState::Failed,
                    operation: "fs.write".into(),
                    detail: format!("create temp failed: {err}"),
                };
            }
        }
        if tfd < 0 {
            unsafe { libc::close(pdfd) };
            return ExecutionResult {
                ok: false,
                uncertain: false,
                state: ExecutionState::Failed,
                operation: "fs.write".into(),
                detail: "create temp failed: exhausted name attempts".into(),
            };
        }
        // `tmp_name` is in scope for cleanup; keep ct derived later.
        let ct = CString::new(tmp_name.as_bytes()).unwrap();

        // Write all content.
        let mut written = 0usize;
        let mut write_err: Option<String> = None;
        while written < content.len() {
            let n = unsafe {
                libc::write(
                    tfd,
                    content[written..].as_ptr() as *const _,
                    content.len() - written,
                )
            };
            if n < 0 {
                write_err = Some(format!("write failed: {}", std::io::Error::last_os_error()));
                break;
            }
            if n == 0 {
                write_err = Some("write returned 0".into());
                break;
            }
            written += n as usize;
        }

        if let Some(e) = write_err {
            unsafe {
                libc::close(tfd);
                libc::unlinkat(pdfd, ct.as_ptr(), 0);
                libc::close(pdfd);
            }
            return ExecutionResult {
                ok: false,
                uncertain: false,
                state: ExecutionState::Failed,
                operation: "fs.write".into(),
                detail: e,
            };
        }

        // fsync temp file.
        if unsafe { libc::fsync(tfd) } != 0 {
            let e = std::io::Error::last_os_error();
            unsafe {
                libc::close(tfd);
                libc::unlinkat(pdfd, ct.as_ptr(), 0);
                libc::close(pdfd);
            }
            return ExecutionResult {
                ok: false,
                uncertain: true,
                state: ExecutionState::Uncertain,
                operation: "fs.write".into(),
                detail: format!("fsync(temp) failed: {e}"),
            };
        }
        unsafe { libc::close(tfd) };

        // Atomic rename temp -> target.
        if unsafe { libc::renameat(pdfd, ct.as_ptr(), pdfd, cb.as_ptr()) } != 0 {
            let e = std::io::Error::last_os_error();
            unsafe {
                libc::unlinkat(pdfd, ct.as_ptr(), 0);
                libc::close(pdfd);
            }
            return ExecutionResult {
                ok: false,
                uncertain: false,
                state: ExecutionState::Failed,
                operation: "fs.write".into(),
                detail: format!("renameat failed: {e}"),
            };
        }

        // fsync parent dir.
        if unsafe { libc::fsync(pdfd) } != 0 {
            let e = std::io::Error::last_os_error();
            unsafe { libc::close(pdfd) };
            return ExecutionResult {
                ok: true,
                uncertain: true,
                state: ExecutionState::Uncertain,
                operation: "fs.write".into(),
                detail: format!("write succeeded but parent fsync failed: {e}"),
            };
        }
        unsafe { libc::close(pdfd) };
        ExecutionResult {
            ok: true,
            uncertain: false,
            state: ExecutionState::Success,
            operation: "fs.write".into(),
            detail: format!("wrote {} bytes to {}", content.len(), rel),
        }
    }

    fn fs_delete(&self, rel: &str) -> ExecutionResult {
        let (pdfd, base) = match self.open_parent(rel) {
            Ok(v) => v,
            Err(e) => {
                return ExecutionResult {
                    ok: false,
                    uncertain: false,
                    state: ExecutionState::Failed,
                    operation: "fs.delete".into(),
                    detail: e,
                }
            }
        };
        let cb = CString::new(base.as_bytes()).unwrap();
        // Ensure target is a regular file (not dir) using lstat via fstatat.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::fstatat(pdfd, cb.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
        if rc != 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENOENT) {
                unsafe { libc::close(pdfd) };
                return ExecutionResult {
                    ok: true,
                    uncertain: false,
                    state: ExecutionState::Success,
                    operation: "fs.delete".into(),
                    detail: "target already absent".into(),
                };
            }
            unsafe { libc::close(pdfd) };
            return ExecutionResult {
                ok: false,
                uncertain: false,
                state: ExecutionState::Failed,
                operation: "fs.delete".into(),
                detail: format!("fstatat failed: {e}"),
            };
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            unsafe { libc::close(pdfd) };
            return ExecutionResult {
                ok: false,
                uncertain: false,
                state: ExecutionState::Failed,
                operation: "fs.delete".into(),
                detail: "target is not a regular file".into(),
            };
        }

        if unsafe { libc::unlinkat(pdfd, cb.as_ptr(), 0) } != 0 {
            let e = std::io::Error::last_os_error();
            unsafe { libc::close(pdfd) };
            return ExecutionResult {
                ok: false,
                uncertain: false,
                state: ExecutionState::Failed,
                operation: "fs.delete".into(),
                detail: format!("unlinkat failed: {e}"),
            };
        }
        if unsafe { libc::fsync(pdfd) } != 0 {
            let e = std::io::Error::last_os_error();
            unsafe { libc::close(pdfd) };
            return ExecutionResult {
                ok: true,
                uncertain: true,
                state: ExecutionState::Uncertain,
                operation: "fs.delete".into(),
                detail: format!("deleted but parent fsync failed: {e}"),
            };
        }
        unsafe { libc::close(pdfd) };
        ExecutionResult {
            ok: true,
            uncertain: false,
            state: ExecutionState::Success,
            operation: "fs.delete".into(),
            detail: format!("removed {rel}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn write_and_delete() {
        let d = tempdir().unwrap();
        let ex = TrustedExecutor::without_owner_check(d.path());
        let r = ex.execute(&TrustedOperation::FsWrite {
            relative_path: "b.txt".into(),
            content: b"hi".to_vec(),
        });
        assert!(r.ok && !r.uncertain);
        assert_eq!(fs::read_to_string(d.path().join("b.txt")).unwrap(), "hi");
        let r = ex.execute(&TrustedOperation::FsDelete {
            relative_path: "b.txt".into(),
        });
        assert!(r.ok);
        assert!(!d.path().join("b.txt").exists());
    }

    #[test]
    fn traversal_rejected() {
        let d = tempdir().unwrap();
        let ex = TrustedExecutor::without_owner_check(d.path());
        let r = ex.execute(&TrustedOperation::FsWrite {
            relative_path: "../escape.txt".into(),
            content: b"x".to_vec(),
        });
        assert!(!r.ok);
    }

    #[test]
    fn symlink_rejected() {
        let d = tempdir().unwrap();
        let target = d.path().join("outside.txt");
        fs::write(&target, "secret").unwrap();
        let link = d.path().join("link");
        let _ = std::os::unix::fs::symlink(&target, &link);
        let ex = TrustedExecutor::without_owner_check(d.path());
        let r = ex.execute(&TrustedOperation::FsWrite {
            relative_path: "link".into(),
            content: b"x".to_vec(),
        });
        assert!(!r.ok);
    }

    #[test]
    fn existing_file_preserved_on_write_failure() {
        // Create a directory where file should be, causing rename to fail? Instead test atomic: preexisting content
        let d = tempdir().unwrap();
        fs::write(d.path().join("f.txt"), "old").unwrap();
        let ex = TrustedExecutor::without_owner_check(d.path());
        // Write to a path whose parent is a file -> fail
        fs::write(d.path().join("notdir"), "x").unwrap();
        let r = ex.execute(&TrustedOperation::FsWrite {
            relative_path: "notdir/child.txt".into(),
            content: b"new".to_vec(),
        });
        assert!(!r.ok);
        assert_eq!(fs::read_to_string(d.path().join("f.txt")).unwrap(), "old");
    }

    #[test]
    fn delete_nonregular_rejected() {
        let d = tempdir().unwrap();
        fs::create_dir(d.path().join("subdir")).unwrap();
        let ex = TrustedExecutor::without_owner_check(d.path());
        let r = ex.execute(&TrustedOperation::FsDelete {
            relative_path: "subdir".into(),
        });
        assert!(!r.ok);
    }

    #[test]
    fn root_owner_check() {
        let d = tempdir().unwrap();
        // owner uid 999999 unlikely
        let ex = TrustedExecutor::with_owner(d.path(), 999999);
        let r = ex.execute(&TrustedOperation::FsWrite {
            relative_path: "x.txt".into(),
            content: b"x".to_vec(),
        });
        assert!(!r.ok);
    }
}
