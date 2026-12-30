//! The name index for the personal scope.
//!
//! Personal mode keeps the encrypted index (`secrets/names-personal.sealed`)
//! sealed under the vault content key: without the password the directory
//! holds no readable names. Protected mode replaces it with the approved
//! plaintext name-to-record-id index inside the protected store; local
//! accounts may read names, Record directories and files stay private.
//!
//! A store written before the index existed migrates once, on first unlock:
//! each old directory is renamed to a fresh id and the index is written.

use std::collections::BTreeMap;
use std::fs;

use keyspout_core::crypto::{Sealed, random_hex};
use keyspout_core::names::{decode_plain_names, open_names, seal_names};
use keyspout_core::vault::Vault;
use keyspout_store::{Store, valid_id, valid_secret_name};

use crate::ops::KspError;

/// The scope the name index covers today.
pub const SCOPE: &str = "personal";

/// Name to opaque directory id.
pub type Index = BTreeMap<String, String>;

/// Load the index, migrating an old directory layout on first unlock.
pub fn load(store: &Store, vault: &Vault) -> Result<Index, KspError> {
    if store.is_protected() {
        if let Some(map) = store.read_plain_names(SCOPE)? {
            return Ok(map);
        }
        // No backward compatibility is required, but an existing sealed index
        // is converted once so a test or upgraded store does not lose names.
        if let Some(sealed) = store.read_names(SCOPE)? {
            let map = open_names(&vault.key, &vault.id, &sealed)
                .map_err(|e| KspError::Format(e.to_string()))?;
            store.write_plain_names(SCOPE, &map)?;
            return Ok(map);
        }
        return migrate(store, vault);
    }
    match store.read_names(SCOPE)? {
        Some(sealed) => {
            open_names(&vault.key, &vault.id, &sealed).map_err(|e| KspError::Format(e.to_string()))
        }
        None => migrate(store, vault),
    }
}

/// Read and authenticate the sealed index without migrating or writing the
/// store. Used by backup, restore and migration verification on untrusted
/// or read-only input.
pub fn read_index_readonly(store: &Store, vault: &Vault) -> Result<Option<Index>, KspError> {
    if store.is_protected() {
        if let Some(map) = store.read_plain_names(SCOPE)? {
            return Ok(Some(map));
        }
        return match store.read_names(SCOPE)? {
            Some(sealed) => Ok(Some(
                open_names(&vault.key, &vault.id, &sealed)
                    .map_err(|e| KspError::Format(e.to_string()))?,
            )),
            None => Ok(None),
        };
    }
    match store.read_names(SCOPE)? {
        Some(sealed) => Ok(Some(
            open_names(&vault.key, &vault.id, &sealed)
                .map_err(|e| KspError::Format(e.to_string()))?,
        )),
        None => Ok(None),
    }
}

/// Save the index: plaintext in Protected mode, sealed in Personal mode.
pub fn save(store: &Store, vault: &Vault, index: &Index) -> Result<(), KspError> {
    if store.is_protected() {
        store.write_plain_names(SCOPE, index)?;
        return Ok(());
    }
    let sealed: Sealed =
        seal_names(&vault.key, &vault.id, index).map_err(|e| KspError::Format(e.to_string()))?;
    store.write_names(SCOPE, &sealed)?;
    Ok(())
}

/// Rename every old name-keyed directory to a random id and write the index.
fn migrate(store: &Store, vault: &Vault) -> Result<Index, KspError> {
    let mut index = Index::new();
    let dir = store.scope_dir(SCOPE);
    if dir.is_dir() {
        let entries =
            fs::read_dir(&dir).map_err(|e| KspError::Io(format!("{}: {e}", dir.display())))?;
        let mut names: Vec<String> = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| KspError::Io(e.to_string()))?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if valid_secret_name(name) && !valid_id(name) {
                names.push(name.to_string());
            }
        }
        names.sort();
        for name in names {
            let old = dir.join(&name);
            let id = random_hex(16).map_err(|e| KspError::Format(e.to_string()))?;
            let new = dir.join(&id);
            fs::rename(&old, &new).map_err(|e| KspError::Io(format!("{}: {e}", old.display())))?;
            index.insert(name, id);
        }
    }
    save(store, vault, &index)?;
    Ok(index)
}

/// Resolve a name to its directory id, migrating the store on first use.
pub fn id(store: &Store, vault: &Vault, name: &str) -> Result<Option<String>, KspError> {
    Ok(load(store, vault)?.get(name).cloned())
}

/// Resolve a name to an id, allocating a fresh one when the name is new.
/// The updated index is saved before it is returned.
pub fn id_or_insert(store: &Store, vault: &Vault, name: &str) -> Result<(String, Index), KspError> {
    let mut index = load(store, vault)?;
    if let Some(existing) = index.get(name) {
        return Ok((existing.clone(), index));
    }
    let id = random_hex(16).map_err(|e| KspError::Format(e.to_string()))?;
    index.insert(name.to_string(), id.clone());
    save(store, vault, &index)?;
    Ok((id, index))
}

/// Drop one name from the index and save.
pub fn remove(store: &Store, vault: &Vault, name: &str) -> Result<(), KspError> {
    let mut index = load(store, vault)?;
    index.remove(name);
    save(store, vault, &index)
}

/// Read the plaintext index for the catalog without unlocking the vault.
/// Validates that the index file is owned by the protected store owner with
/// the expected public read ACL when it exists.
pub fn read_catalog_index(store: &Store, owner_uid: u32) -> Result<Index, KspError> {
    let path = store.plain_names_path(SCOPE)?;
    if !path.exists() {
        return Ok(Index::new());
    }
    let meta = fs::symlink_metadata(&path)
        .map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(KspError::Usage(
            "the plaintext name index is not a regular file".into(),
        ));
    }
    use std::os::unix::fs::MetadataExt;
    if meta.uid() != owner_uid || meta.mode() & 0o777 != 0o600 {
        return Err(KspError::Usage(
            "the plaintext name index has unexpected ownership or mode".into(),
        ));
    }
    if !keyspout_store::public_read_acl_ok(&path, false, true)? {
        return Err(KspError::Usage(
            "the plaintext name index does not carry the expected public read ACL".into(),
        ));
    }
    let bytes = fs::read(&path).map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
    if bytes.len() > 256 * 1024 {
        return Err(KspError::Usage(
            "the plaintext name index is too large".into(),
        ));
    }
    decode_plain_names(&bytes).map_err(|e| KspError::Format(e.to_string()))
}
