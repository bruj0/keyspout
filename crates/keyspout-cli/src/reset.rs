//! Reset an existing vault: write a complete encrypted backup, verify it,
//! delete the store contents except backups, and report anything left behind.
//!
//! The backup covers every file except `backups/`, the lock, the discovery
//! marker and sweep logs. It includes agent keys, shares, review records,
//! counters, the sweep proof and the Protected binding, so a reset is
//! recoverable.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use keyspout_core::crypto::{self, Sealed};
use keyspout_core::protected::{BINDING_VERSION, Mode, ProtectedBinding};
use keyspout_core::vault::{Vault, VaultFile};
use keyspout_store::{Store, write_private};
use serde::{Deserialize, Serialize};

use crate::ops::{KspError, now};
use crate::protected;

const FULL_BACKUP_FORMAT: &str = "ksp-full-backup-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FullBackupArchive {
    format: String,
    created_at: u64,
    mode: Mode,
    vault_id: String,
    archive_vault: VaultFile,
    sealed: Sealed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FullBackupPayload {
    files: BTreeMap<String, String>,
}

/// What a verified reset backup contains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullBackupInfo {
    pub vault_id: String,
    pub mode: Mode,
    pub file_count: usize,
    pub created_at: u64,
}

/// The default backup location inside the store root. The whole `backups`
/// directory survives reset.
pub fn backup_path(root: &Path, now_secs: u64, suffix: &str) -> PathBuf {
    root.join("backups")
        .join(format!("reset-{now_secs}{suffix}.json"))
}

fn allowed_rel(rel: &str) -> bool {
    if rel.is_empty()
        || rel == "backups"
        || rel.starts_with("backups/")
        || rel == ".lock"
        || rel == keyspout_core::protected::MARKER_FILE
        || rel == "setup-journal.json"
    {
        return false;
    }
    if rel.starts_with("sweeper/") && rel.ends_with(".log") {
        return false;
    }
    let path = Path::new(rel);
    !path.is_absolute()
        && !path.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
        && !rel.contains('\0')
}

fn collect_all(root: &Path, rel: &str, out: &mut Vec<(String, Vec<u8>)>) -> Result<(), KspError> {
    let path = if rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    };
    let meta = fs::symlink_metadata(&path)
        .map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(KspError::Usage(format!(
            "backup refuses symlink {}",
            path.display()
        )));
    }
    if meta.is_dir() {
        for entry in
            fs::read_dir(&path).map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?
        {
            let entry = entry.map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let child = if rel.is_empty() {
                name.to_string()
            } else {
                format!("{rel}/{name}")
            };
            if !allowed_rel(&child) {
                continue;
            }
            collect_all(root, &child, out)?;
        }
    } else if meta.is_file() {
        if !allowed_rel(rel) {
            return Err(KspError::Usage(format!(
                "backup refuses unexpected file {rel}"
            )));
        }
        let bytes =
            fs::read(&path).map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
        out.push((rel.to_string(), bytes));
    } else {
        return Err(KspError::Usage(format!(
            "backup refuses special file {}",
            path.display()
        )));
    }
    Ok(())
}

fn parse_binding(payload: &FullBackupPayload) -> Result<Option<ProtectedBinding>, KspError> {
    let Some(b64) = payload.files.get("binding.json") else {
        return Ok(None);
    };
    let bytes = STANDARD
        .decode(b64)
        .map_err(|_| KspError::Format("backup binding.json is not base64".into()))?;
    let binding: ProtectedBinding = serde_json::from_slice(&bytes)
        .map_err(|e| KspError::Format(format!("backup binding.json is not valid: {e}")))?;
    if binding.version != BINDING_VERSION || binding.mode != Mode::Protected {
        return Err(KspError::Usage(
            "backup binding.json has an unsupported Protected format".into(),
        ));
    }
    Ok(Some(binding))
}

/// Write a complete, encrypted, authenticated backup of `store` to
/// `out_path` and verify it before returning. Nothing is deleted here.
pub fn create_full_backup(
    store: &Store,
    out_path: &Path,
    password: &str,
    now_secs: u64,
) -> Result<FullBackupInfo, KspError> {
    if store.is_protected() {
        store.validate_protected_tree()?;
    }
    let vault_id = protected::verify_records(store, password)?;
    let mut files = Vec::new();
    collect_all(store.root(), "", &mut files)?;
    if !files.iter().any(|(rel, _)| rel == "vault.json") {
        return Err(KspError::Usage(
            "the store has no vault.json to back up".into(),
        ));
    }
    let mut map = BTreeMap::new();
    for (rel, bytes) in files {
        map.insert(rel, STANDARD.encode(bytes));
    }
    let payload = FullBackupPayload { files: map };
    let plain = serde_json::to_vec(&payload).map_err(|e| KspError::Format(e.to_string()))?;
    let (archive_vault, archive_key) =
        Vault::create(password).map_err(|e| KspError::Usage(e.to_string()))?;
    let sealed = crypto::seal(&archive_key.key, archive_vault.id.as_bytes(), &plain)
        .map_err(|e| KspError::Format(e.to_string()))?;
    let mode = if store.is_protected() {
        Mode::Protected
    } else {
        Mode::Personal
    };
    let archive = FullBackupArchive {
        format: FULL_BACKUP_FORMAT.into(),
        created_at: now_secs,
        mode,
        vault_id,
        archive_vault,
        sealed,
    };
    let bytes = serde_json::to_vec_pretty(&archive).map_err(|e| KspError::Format(e.to_string()))?;
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| KspError::Io(format!("{}: {e}", parent.display())))?;
    }
    write_private(out_path, &bytes)?;
    let expected = if store.is_protected() {
        store.read_binding().ok().flatten()
    } else {
        None
    };
    verify_full_backup(out_path, password, expected.as_ref())
}

/// Open and verify a full backup with `password`. Returns the vault id,
/// mode and file count. When `expected_binding` is supplied, the archived
/// binding must match it.
pub fn verify_full_backup(
    archive_path: &Path,
    password: &str,
    expected_binding: Option<&ProtectedBinding>,
) -> Result<FullBackupInfo, KspError> {
    let meta = fs::symlink_metadata(archive_path)
        .map_err(|e| KspError::Io(format!("{}: {e}", archive_path.display())))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(KspError::Usage(format!(
            "the backup {} is not a regular file",
            archive_path.display()
        )));
    }
    if meta.mode() & 0o777 != 0o600 {
        return Err(KspError::Usage(format!(
            "the backup {} must have mode 0600",
            archive_path.display()
        )));
    }
    let text = fs::read_to_string(archive_path)
        .map_err(|e| KspError::Io(format!("{}: {e}", archive_path.display())))?;
    let archive: FullBackupArchive = serde_json::from_str(&text)
        .map_err(|e| KspError::Format(format!("the backup archive is not valid: {e}")))?;
    if archive.format != FULL_BACKUP_FORMAT {
        return Err(KspError::Usage("unsupported backup format".into()));
    }
    if archive.created_at > now().saturating_add(60) {
        return Err(KspError::Usage(
            "the backup archive creation date is in the future".into(),
        ));
    }
    let archive_key = Vault::open(&archive.archive_vault, password)
        .map_err(|_| KspError::Usage("the backup password does not open this archive".into()))?;
    let plain = crypto::open(
        &archive_key.key,
        archive.archive_vault.id.as_bytes(),
        &archive.sealed,
    )
    .map_err(|_| KspError::Usage("the backup archive failed authentication".into()))?;
    let payload: FullBackupPayload = serde_json::from_slice(&plain)
        .map_err(|e| KspError::Format(format!("backup payload is not valid: {e}")))?;
    let mut vault_file: Option<VaultFile> = None;
    for (rel, b64) in &payload.files {
        if !allowed_rel(rel) {
            return Err(KspError::Usage(format!(
                "backup contains an escaping or unsupported path: {rel}"
            )));
        }
        let bytes = STANDARD
            .decode(b64)
            .map_err(|_| KspError::Format(format!("backup file {rel} is not base64")))?;
        if rel == "vault.json" {
            let file: VaultFile = serde_json::from_slice(&bytes)
                .map_err(|e| KspError::Format(format!("backup vault.json is not valid: {e}")))?;
            vault_file = Some(file);
        }
    }
    let vault_file = vault_file
        .ok_or_else(|| KspError::Usage("backup archive does not contain vault.json".into()))?;
    if vault_file.id != archive.vault_id {
        return Err(KspError::Usage(
            "the backup vault id does not match the archive header".into(),
        ));
    }
    Vault::open(&vault_file, password)
        .map_err(|_| KspError::Usage("the backup vault does not open with the password".into()))?;
    let binding = parse_binding(&payload)?;
    match archive.mode {
        Mode::Protected => {
            if let (Some(expected), Some(archived)) = (expected_binding, binding.as_ref())
                && expected != archived
            {
                return Err(KspError::Usage(
                    "the backup binding does not match the current Protected binding".into(),
                ));
            }
            if expected_binding.is_some() && binding.is_none() {
                return Err(KspError::Usage(
                    "a Protected backup must contain binding.json".into(),
                ));
            }
        }
        Mode::Personal => {
            if binding.is_some() {
                return Err(KspError::Usage(
                    "a Personal backup must not contain a Protected binding".into(),
                ));
            }
        }
    }
    Ok(FullBackupInfo {
        vault_id: archive.vault_id,
        mode: archive.mode,
        file_count: payload.files.len(),
        created_at: archive.created_at,
    })
}

fn remove_preserving(
    path: &Path,
    rel: &str,
    preserve: &[PathBuf],
    deleted: &mut Vec<String>,
    remaining: &mut Vec<String>,
) {
    let is_preserved = preserve.iter().any(|p| p == Path::new(rel));
    if is_preserved {
        return;
    }
    let keeps_descendant = preserve
        .iter()
        .any(|p| p.starts_with(rel) && p != Path::new(rel));
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(_) => {
            remaining.push(path.display().to_string());
            return;
        }
    };
    if meta.is_dir() && keeps_descendant {
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let child_rel = if rel.is_empty() {
                    name.to_string_lossy().to_string()
                } else {
                    format!("{rel}/{}", name.to_string_lossy())
                };
                remove_preserving(&entry.path(), &child_rel, preserve, deleted, remaining);
            }
        }
        return;
    }
    let result = if meta.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    };
    match result {
        Ok(()) => deleted.push(rel.to_string()),
        Err(_) => remaining.push(path.display().to_string()),
    }
}

/// Delete every entry under `root` except the `backups` directory and the
/// relative `preserve` paths (for example a trusted binary under the root).
/// Returns the deleted and preserved relative paths, or an error naming what
/// could not be removed.
pub fn clear_store(
    root: &Path,
    preserve: &[PathBuf],
) -> Result<(Vec<String>, Vec<String>), KspError> {
    let meta =
        fs::symlink_metadata(root).map_err(|e| KspError::Io(format!("{}: {e}", root.display())))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(KspError::Usage(format!(
            "the store root {} is not a directory; refusing to reset it",
            root.display()
        )));
    }
    let mut deleted = Vec::new();
    let mut remaining = Vec::new();
    let entries =
        fs::read_dir(root).map_err(|e| KspError::Io(format!("{}: {e}", root.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| KspError::Io(format!("{}: {e}", root.display())))?;
        let name = entry.file_name();
        let rel = name.to_string_lossy().to_string();
        if rel == "backups" || rel == ".lock" {
            continue;
        }
        remove_preserving(&entry.path(), &rel, preserve, &mut deleted, &mut remaining);
    }
    if !remaining.is_empty() {
        return Err(KspError::Usage(format!(
            "reset could not remove every store path; remaining: {}",
            remaining.join(", ")
        )));
    }
    let mut kept = vec!["backups".to_string()];
    kept.extend(preserve.iter().map(|p| p.display().to_string()));
    Ok((deleted, kept))
}

/// Create the backups directory inside a store root with private
/// permissions when it does not exist.
pub fn ensure_backups_dir(root: &Path) -> Result<(), KspError> {
    let dir = root.join("backups");
    if !dir.exists() {
        fs::create_dir_all(&dir).map_err(|e| KspError::Io(format!("{}: {e}", dir.display())))?;
    }
    let mut perms = fs::metadata(&dir)
        .map_err(|e| KspError::Io(format!("{}: {e}", dir.display())))?
        .permissions();
    use std::os::unix::fs::PermissionsExt;
    perms.set_mode(0o700);
    fs::set_permissions(&dir, perms)
        .map_err(|e| KspError::Io(format!("{}: {e}", dir.display())))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("ksp-reset-test-{}-{label}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        fs::canonicalize(&path).unwrap()
    }

    fn seeded_store(label: &str) -> (PathBuf, Store, String) {
        let parent = temp_dir(label);
        let store = Store::at(parent.join("store"));
        store.ensure().unwrap();
        let password = "correct horse battery staple".to_string();
        let (file, _vault) = Vault::create(&password).unwrap();
        store.write_vault(&file).unwrap();
        store
            .write_schedule(&keyspout_store::Schedule {
                interval_secs: 3600,
                command: "ksp sweep".into(),
            })
            .unwrap();
        store
            .write_proof(&keyspout_store::SweepProof {
                interval_secs: 3600,
                ran_at: 1000,
                removed: vec![],
            })
            .unwrap();
        write_private(&store.root().join("agents").join("a.key"), b"agent-key").unwrap();
        write_private(&store.root().join("shares").join("s.ksp"), b"share-token").unwrap();
        fs::create_dir(store.root().join("reviews")).unwrap();
        fs::set_permissions(
            store.root().join("reviews"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        write_private(&store.root().join("reviews").join("r.json"), b"{}").unwrap();
        (parent, store, password)
    }

    #[test]
    fn full_backup_is_encrypted_and_verified_before_any_reset() {
        let (parent, store, password) = seeded_store("backup");
        let backup = backup_path(store.root(), 1234, "");
        let info = create_full_backup(&store, &backup, &password, 1234).unwrap();
        assert_eq!(info.mode, Mode::Personal);
        assert!(info.file_count >= 6, "backup missed files: {info:?}");
        let text = fs::read_to_string(&backup).unwrap();
        for forbidden in ["agents/a.key", "shares/s.ksp", "share-token", "agent-key"] {
            assert!(!text.contains(forbidden), "backup exposed {forbidden}");
        }
        let mode = fs::symlink_metadata(&backup).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600);
        verify_full_backup(&backup, &password, None).unwrap();

        let err = verify_full_backup(&backup, "wrong password", None)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("password does not open") || err.contains("failed authentication"),
            "{err}"
        );

        // A tampered sealed body fails authentication.
        let mut doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        let bytes = doc["sealed"]["ct"].as_array().unwrap().clone();
        let first = bytes[0].as_u64().unwrap();
        doc["sealed"]["ct"][0] = serde_json::json!((first + 1) % 256);
        let tampered = parent.join("tampered.json");
        write_private(&tampered, &serde_json::to_vec(&doc).unwrap()).unwrap();
        assert!(verify_full_backup(&tampered, &password, None).is_err());
        let _ = fs::remove_dir_all(&parent);
    }

    #[test]
    fn clear_store_keeps_backups_and_the_configuration() {
        let parent = temp_dir("clear");
        let root = parent.join("store");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(root.join("backups")).unwrap();
        fs::set_permissions(root.join("backups"), fs::Permissions::from_mode(0o700)).unwrap();
        write_private(&root.join("backups").join("old.json"), b"keep").unwrap();
        write_private(&root.join("config.json"), b"{}").unwrap();
        write_private(&root.join("vault.json"), b"{}").unwrap();
        write_private(&root.join("protected.json"), b"{}").unwrap();

        let (deleted, preserved) = clear_store(&root, &[PathBuf::from("config.json")]).unwrap();
        assert!(deleted.iter().any(|d| d == "vault.json"));
        assert!(deleted.iter().any(|d| d == "protected.json"));
        assert!(root.join("backups").join("old.json").is_file());
        assert!(root.join("config.json").is_file());
        assert!(!root.join("vault.json").exists());
        assert!(!root.join("protected.json").exists());
        assert!(preserved.iter().any(|p| p == "config.json"));
        let _ = fs::remove_dir_all(&parent);
    }
}
