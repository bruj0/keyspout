//! Platform adapter for the store's OS-specific permission probing and ACL
//! operations.
//!
//! Only this module may hold target-specific commands. The macOS
//! implementation inspects extended ACLs with `ls -lde` and grants explicit
//! read/traverse ACLs with `chmod +a`; every other platform refuses Protected
//! validation rather than silently pretending an ACL check ran.

use std::path::Path;

use crate::StoreError;

/// One parsed extended ACL entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AclEntry {
    pub allow: bool,
    pub subject: String,
    pub perms: Vec<String>,
}

/// Report whether an extended ACL grants access on `path`.
pub fn has_extended_acl(path: &Path) -> Result<bool, StoreError> {
    Ok(acl_entries(path)?.iter().any(|entry| entry.allow))
}

/// Read every extended ACL entry on `path`.
pub fn acl_entries(path: &Path) -> Result<Vec<AclEntry>, StoreError> {
    imp::acl_entries(path)
}

/// Grant one ACL entry. `subject` is an account name or `everyone`; `perms`
/// is a macOS ACL permission list such as `read` or `read,search`.
pub fn grant_acl(subject: &str, perms: &str, path: &Path) -> Result<(), StoreError> {
    imp::grant_acl(subject, perms, path)
}

/// Whether the ACL entries permit public read (files) or list/traverse
/// (directories) and grant nothing else. A path with no allow entry is
/// accepted only when `required` is false.
pub fn public_read_acl_ok(
    path: &Path,
    directory: bool,
    required: bool,
) -> Result<bool, StoreError> {
    let entries = acl_entries(path)?;
    let allow: Vec<&AclEntry> = entries.iter().filter(|e| e.allow).collect();
    if allow.is_empty() {
        return Ok(!required);
    }
    if allow.len() != 1 {
        return Ok(false);
    }
    let entry = allow[0];
    if entry.subject != "group:everyone" && entry.subject != "everyone" {
        return Ok(false);
    }
    let mut perms = entry.perms.clone();
    perms.sort();
    let expected: Vec<String> = if directory {
        vec!["list".to_string(), "search".to_string()]
    } else {
        vec!["read".to_string()]
    };
    Ok(perms == expected)
}

/// Whether an ACL grants only the named subject the expected permissions and
/// nothing else. Used by the file exchange.
pub fn acl_is_exact(
    path: &Path,
    subject: &str,
    expected_perms: &[&str],
    required: bool,
) -> Result<bool, StoreError> {
    let entries = acl_entries(path)?;
    let allow: Vec<&AclEntry> = entries.iter().filter(|e| e.allow).collect();
    if allow.is_empty() {
        return Ok(!required);
    }
    if allow.len() != 1 {
        return Ok(false);
    }
    let entry = allow[0];
    let expected_subject = format!("user:{subject}");
    if entry.subject != expected_subject && entry.subject != subject {
        return Ok(false);
    }
    let mut perms = entry.perms.clone();
    perms.sort();
    let mut expected: Vec<String> = expected_perms.iter().map(|p| p.to_string()).collect();
    expected.sort();
    Ok(perms == expected)
}

#[cfg(target_os = "macos")]
mod imp {
    use std::process::Command;

    use super::{AclEntry, Path};
    use crate::StoreError;

    pub fn acl_entries(path: &Path) -> Result<Vec<AclEntry>, StoreError> {
        let out = Command::new("/bin/ls")
            .arg("-lde")
            .arg(path)
            .output()
            .map_err(|e| StoreError::Io(format!("{}: {e}", path.display())))?;
        if !out.status.success() {
            if String::from_utf8_lossy(&out.stderr).contains("No such file") {
                return Ok(Vec::new());
            }
            return Err(StoreError::Io(format!(
                "could not inspect permissions on {}",
                path.display()
            )));
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut entries = Vec::new();
        let mut lines = text.lines();
        // The first line is the mode/owner line. Its trailing `+` or `@`
        // differs across macOS releases, so parse numbered ACL lines instead.
        lines.next();
        for line in lines {
            let line = line.trim();
            let Some(rest) = line.split_once(':').map(|(_, r)| r.trim()) else {
                continue;
            };
            let (allow, subject, perms_text) =
                if let Some((subject, perms)) = rest.split_once(" allow ") {
                    (true, subject.trim(), perms.trim())
                } else if let Some((subject, perms)) = rest.split_once(" deny ") {
                    (false, subject.trim(), perms.trim())
                } else {
                    continue;
                };
            let perms = perms_text
                .split(',')
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>();
            entries.push(AclEntry {
                allow,
                subject: subject.to_string(),
                perms,
            });
        }
        Ok(entries)
    }

    pub fn grant_acl(subject: &str, perms: &str, path: &Path) -> Result<(), StoreError> {
        if subject.is_empty()
            || !subject
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(StoreError::Unsafe(
                path.to_path_buf(),
                "the ACL subject is not a safe account name".into(),
            ));
        }
        if perms.is_empty()
            || !perms
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b',' || b == b'-')
        {
            return Err(StoreError::Unsafe(
                path.to_path_buf(),
                "the ACL permission list is not valid".into(),
            ));
        }
        let spec = format!("{subject} allow {perms}");
        let out = Command::new("/bin/chmod")
            .args(["+a", &spec])
            .arg(path)
            .output()
            .map_err(|e| StoreError::Io(format!("{}: {e}", path.display())))?;
        if !out.status.success() {
            return Err(StoreError::Io(format!(
                "could not grant ACL on {}: {}",
                path.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(())
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    use super::{AclEntry, Path};
    use crate::StoreError;

    fn unsupported(path: &Path) -> StoreError {
        StoreError::Unsafe(
            path.to_path_buf(),
            "Protected mode permission checks are not supported on this platform yet".into(),
        )
    }

    pub fn acl_entries(path: &Path) -> Result<Vec<AclEntry>, StoreError> {
        Err(unsupported(path))
    }

    pub fn grant_acl(_subject: &str, _perms: &str, path: &Path) -> Result<(), StoreError> {
        Err(unsupported(path))
    }
}
