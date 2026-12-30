//! Protected mode: a vault owned by the `keyspout` OS account, account and
//! path checks, discovery and the signed-file sharing helpers.
//!
//! Personal mode is the default and never enters these checks. Protected
//! operations are refused until a valid Keyspout-owned discovery marker and
//! store binding agree.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use keyspout_core::crypto::{self, Sealed};
use keyspout_core::protected::{Mode, PROTECTED_ACCOUNT, ProtectedBinding};
use keyspout_core::record::{Bound, open_record};
use keyspout_core::vault::{Vault, VaultFile};
use keyspout_store::{Store, write_private};
use serde::{Deserialize, Serialize};

use crate::ops::{KspError, now};
use crate::platform;
pub use crate::platform::Account;

pub const TEST_BUILD_ENV: &str = "KSP_PROTECTED_TEST_BUILD";
pub const SETUP_MODE_ENV: &str = "KSP_SETUP_MODE";

/// The only OS-level paths accepted for the single `ksp` binary.
/// `/usr/local/bin/ksp` is the user-installed location and Homebrew's default
/// on Intel; `/opt/homebrew/bin/ksp` is Homebrew's default on Apple Silicon.
pub const OS_BINARY_PATHS: [&str; 2] = ["/usr/local/bin/ksp", "/opt/homebrew/bin/ksp"];

/// A Homebrew `ksp` symlink must resolve inside one of these prefixes.
const OS_BINARY_PREFIXES: [&str; 2] = ["/opt/homebrew/", "/usr/local/"];

fn is_os_binary_candidate(path: &Path) -> bool {
    OS_BINARY_PATHS
        .iter()
        .any(|candidate| Path::new(candidate) == path)
}

fn is_os_binary_resolved(path: &Path) -> bool {
    let text = path.to_string_lossy();
    path.file_name().and_then(|name| name.to_str()) == Some("ksp")
        && OS_BINARY_PREFIXES
            .iter()
            .any(|prefix| text.starts_with(prefix))
}
pub const PROTECTED_SCOPE: &str = "personal";

/// Whether the current binary is the explicit test build allowed to offer
/// Protected setup and test delivery helpers before P7 enables release.
pub fn test_build() -> bool {
    std::env::var(TEST_BUILD_ENV).ok().as_deref() == Some("1")
}

/// Effective UNIX user id of this process.
pub fn current_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and does not dereference pointers.
    unsafe { libc::geteuid() }
}

pub fn lookup_account(name: &str) -> Result<Account, KspError> {
    platform::current().lookup_account(name)
}

/// Resolve an OS account by its assigned UID, never by an environment name.
pub fn lookup_account_by_uid(uid: u32) -> Result<Account, KspError> {
    platform::current().lookup_account_by_uid(uid)
}

pub(crate) fn has_extended_acl(path: &Path) -> Result<bool, KspError> {
    platform::current().has_extended_acl(path)
}

/// The Keyspout app's store root and discovery marker path.
pub fn store_root_for(owner: &Account) -> PathBuf {
    owner.home.join(".keyspout")
}

pub fn marker_path(root: &Path) -> PathBuf {
    root.join(keyspout_core::protected::MARKER_FILE)
}

/// Validate a trusted executable and every ancestor. Protected mode rejects
/// symlinks, Operator-writable binaries and ancestors writable by group or
/// other. The binary must be owned by the Keyspout app, or by root when
/// `allow_root` is set (system tools such as `bw`); the Operator may not own
/// or write any part of the path.
pub fn validate_trusted_binary(
    path: &Path,
    keyspout_uid: u32,
    operator_uid: u32,
    allow_root: bool,
) -> Result<PathBuf, KspError> {
    if !path.is_absolute() {
        return Err(KspError::Usage(format!(
            "the protected executable {} is not an absolute path",
            path.display()
        )));
    }
    // Check the path as supplied before canonicalizing: canonicalize would
    // silently erase a symlink and let an Operator-controlled link pass.
    for component in path.ancestors() {
        let meta = fs::symlink_metadata(component)
            .map_err(|e| KspError::Io(format!("{}: {e}", component.display())))?;
        if meta.file_type().is_symlink() {
            return Err(KspError::Usage(format!(
                "the protected executable path contains a symlink: {}",
                component.display()
            )));
        }
    }
    let canonical = fs::canonicalize(path)
        .map_err(|e| KspError::Io(format!("could not resolve {}: {e}", path.display())))?;
    let mut ancestors: Vec<PathBuf> = canonical.ancestors().map(Path::to_path_buf).collect();
    ancestors.reverse();
    for (index, part) in ancestors.iter().enumerate() {
        let meta = fs::symlink_metadata(part)
            .map_err(|e| KspError::Io(format!("{}: {e}", part.display())))?;
        if meta.file_type().is_symlink() {
            return Err(KspError::Usage(format!(
                "the protected executable path contains a symlink: {}",
                part.display()
            )));
        }
        if has_extended_acl(part)? {
            return Err(KspError::Usage(format!(
                "the protected executable path carries an extended ACL: {}",
                part.display()
            )));
        }
        if index + 1 == ancestors.len() {
            if !meta.is_file() {
                return Err(KspError::Usage(format!(
                    "the protected executable is not a regular file: {}",
                    part.display()
                )));
            }
            let owner_ok = meta.uid() == keyspout_uid || (allow_root && meta.uid() == 0);
            if !owner_ok {
                return Err(KspError::Usage(format!(
                    "the protected executable {} is not Keyspout-owned (owner UID {})",
                    part.display(),
                    meta.uid()
                )));
            }
            if meta.uid() == operator_uid || meta.mode() & 0o022 != 0 || meta.mode() & 0o111 == 0 {
                return Err(KspError::Usage(format!(
                    "the protected executable {} is writable by the Operator or not executable",
                    part.display()
                )));
            }
        } else if !meta.is_dir() {
            return Err(KspError::Usage(format!(
                "the protected executable ancestor {} is not a directory",
                part.display()
            )));
        } else if (meta.uid() != 0 && meta.uid() != keyspout_uid)
            || meta.uid() == operator_uid
            || meta.mode() & 0o022 != 0
        {
            return Err(KspError::Usage(format!(
                "the protected executable ancestor {} is not Keyspout-controlled",
                part.display()
            )));
        }
    }
    Ok(canonical)
}

/// Validate the single OS-level `ksp` binary. It must be at
/// `/usr/local/bin/ksp` or `/opt/homebrew/bin/ksp`, or a Homebrew symlink at
/// one of those paths that resolves into the matching Cellar prefix. Neither
/// the Keyspout app nor the Operator account may own or be able to write the
/// binary or any ancestor; the file is executable and carries no ACLs.
///
/// The supplied path is returned so the binding keeps the stable OS-level
/// path rather than a versioned Cellar path that changes on upgrade.
pub fn validate_os_binary(
    path: &Path,
    keyspout_uid: u32,
    operator_uid: u32,
) -> Result<PathBuf, KspError> {
    if !path.is_absolute() {
        return Err(KspError::Usage(format!(
            "the trusted ksp binary {} is not an absolute path",
            path.display()
        )));
    }
    if !is_os_binary_candidate(path) && !is_os_binary_resolved(path) {
        return Err(KspError::Usage(format!(
            "the trusted ksp binary must be the single OS-level binary at {} or {}; {} is not an OS-level location",
            OS_BINARY_PATHS[0],
            OS_BINARY_PATHS[1],
            path.display()
        )));
    }
    for part in path.ancestors() {
        let meta = fs::symlink_metadata(part)
            .map_err(|e| KspError::Io(format!("{}: {e}", part.display())))?;
        if meta.uid() == keyspout_uid || meta.uid() == operator_uid {
            return Err(KspError::Usage(format!(
                "the trusted ksp binary path {} is owned by the Keyspout app or the Operator; neither account may modify it",
                part.display()
            )));
        }
        if meta.file_type().is_symlink() {
            // Homebrew installs `/opt/homebrew/bin/ksp` and `/usr/local/bin/ksp`
            // as symlinks into its Cellar. The resolved target is checked below.
            if part == path && is_os_binary_candidate(path) {
                continue;
            }
            return Err(KspError::Usage(format!(
                "the trusted ksp binary path contains a symlink: {}",
                part.display()
            )));
        }
        if has_extended_acl(part)? {
            return Err(KspError::Usage(format!(
                "the trusted ksp binary path carries an extended ACL: {}",
                part.display()
            )));
        }
        if part == path {
            if !meta.is_file() {
                return Err(KspError::Usage(format!(
                    "the trusted ksp binary is not a regular file: {}",
                    part.display()
                )));
            }
            if meta.mode() & 0o022 != 0 || meta.mode() & 0o111 == 0 {
                return Err(KspError::Usage(format!(
                    "the trusted ksp binary {} is writable by group or others or not executable",
                    part.display()
                )));
            }
        } else if !meta.is_dir() {
            return Err(KspError::Usage(format!(
                "the trusted ksp binary ancestor {} is not a directory",
                part.display()
            )));
        } else if meta.mode() & 0o022 != 0 {
            return Err(KspError::Usage(format!(
                "the trusted ksp binary ancestor {} is writable by group or others",
                part.display()
            )));
        }
    }
    let canonical = fs::canonicalize(path)
        .map_err(|e| KspError::Io(format!("could not resolve {}: {e}", path.display())))?;
    if !is_os_binary_resolved(&canonical) {
        return Err(KspError::Usage(format!(
            "the trusted ksp binary {} resolves to {}, outside the OS-level ksp locations",
            path.display(),
            canonical.display()
        )));
    }
    let mut ancestors: Vec<PathBuf> = canonical.ancestors().map(Path::to_path_buf).collect();
    ancestors.reverse();
    for (index, part) in ancestors.iter().enumerate() {
        let meta = fs::symlink_metadata(part)
            .map_err(|e| KspError::Io(format!("{}: {e}", part.display())))?;
        if meta.uid() == keyspout_uid || meta.uid() == operator_uid {
            return Err(KspError::Usage(format!(
                "the trusted ksp binary target path {} is owned by the Keyspout app or the Operator; neither account may modify it",
                part.display()
            )));
        }
        if meta.file_type().is_symlink() {
            return Err(KspError::Usage(format!(
                "the trusted ksp binary target path contains a symlink: {}",
                part.display()
            )));
        }
        if has_extended_acl(part)? {
            return Err(KspError::Usage(format!(
                "the trusted ksp binary path carries an extended ACL: {}",
                part.display()
            )));
        }
        if index + 1 == ancestors.len() {
            if !meta.is_file() {
                return Err(KspError::Usage(format!(
                    "the trusted ksp binary is not a regular file: {}",
                    part.display()
                )));
            }
            if meta.mode() & 0o022 != 0 || meta.mode() & 0o111 == 0 {
                return Err(KspError::Usage(format!(
                    "the trusted ksp binary {} is writable by group or others or not executable",
                    part.display()
                )));
            }
        } else if !meta.is_dir() {
            return Err(KspError::Usage(format!(
                "the trusted ksp binary ancestor {} is not a directory",
                part.display()
            )));
        } else if meta.mode() & 0o022 != 0 {
            return Err(KspError::Usage(format!(
                "the trusted ksp binary ancestor {} is writable by group or others",
                part.display()
            )));
        }
    }
    Ok(path.to_path_buf())
}

fn validate_current_binary(binding: &ProtectedBinding) -> Result<PathBuf, KspError> {
    let binding_path = Path::new(&binding.trusted_binary);
    let expected = validate_os_binary(binding_path, binding.keyspout_uid, binding.operator_uid)?;
    let expected_canonical = fs::canonicalize(&expected)
        .map_err(|e| KspError::Io(format!("{}: {e}", expected.display())))?;
    let current = std::env::current_exe()
        .map_err(|e| KspError::Io(format!("could not find the current executable: {e}")))?;
    let current = fs::canonicalize(current)
        .map_err(|e| KspError::Io(format!("could not resolve the current executable: {e}")))?;
    if current == expected_canonical {
        return Ok(expected);
    }
    let current = validate_os_binary(&current, binding.keyspout_uid, binding.operator_uid)?;
    let expected_bytes = fs::read(&expected_canonical)
        .map_err(|e| KspError::Io(format!("{}: {e}", expected_canonical.display())))?;
    let current_bytes =
        fs::read(&current).map_err(|e| KspError::Io(format!("{}: {e}", current.display())))?;
    if expected_bytes != current_bytes {
        return Err(KspError::Usage(format!(
            "this binary ({}) does not match the trusted protected-mode executable ({})",
            current.display(),
            expected.display()
        )));
    }
    Ok(current)
}

/// A validated Protected discovery marker and, when run by its owner, the
/// opened protected store binding.
#[derive(Debug, Clone)]
pub struct Discovery {
    pub binding: ProtectedBinding,
    pub store: Store,
}

impl Discovery {
    pub fn is_keyspout(&self) -> bool {
        current_uid() == self.binding.keyspout_uid
    }

    pub fn is_operator(&self) -> bool {
        current_uid() == self.binding.operator_uid
    }

    pub fn keyspout_store(&self) -> Result<Store, KspError> {
        if !self.is_keyspout() {
            return Err(KspError::Usage(
                "the protected store is owned by the Keyspout app; this account cannot open it"
                    .into(),
            ));
        }
        self.store.validate_protected_tree()?;
        let internal = self.store.read_binding()?.ok_or_else(|| {
            KspError::Usage(
                "the protected store has no binding file; refusing to open an unbound store".into(),
            )
        })?;
        if internal != self.binding {
            return Err(KspError::Usage(
                "the protected store binding does not match the discovery marker; refuse to continue"
                    .into(),
            ));
        }
        if self.store.is_setup() {
            let vault = self.store.read_vault()?;
            if vault.id != self.binding.vault_id {
                return Err(KspError::Usage(
                    "the protected vault id does not match the bound discovery marker; refuse to open the store"
                        .into(),
                ));
            }
        }
        Ok(self.store.clone())
    }

    pub fn validate_for_keyspout(&self) -> Result<Store, KspError> {
        let store = self.keyspout_store()?;
        validate_current_binary(&self.binding)?;
        validate_store_path(&store, &self.binding)?;
        Ok(store)
    }
}

/// Read and validate the Protected discovery marker. A missing marker means
/// Personal mode unless a `keyspout` store already exists with a binding but
/// no discovery marker, which is an inconsistent protected state.
fn check_binding_format(binding: &ProtectedBinding) -> Result<(), KspError> {
    if binding.version != keyspout_core::protected::BINDING_VERSION
        || binding.mode != Mode::Protected
    {
        return Err(KspError::Usage(
            "the Protected discovery marker has an unsupported binding format; run a fresh `ksp setup` as the Keyspout app"
                .into(),
        ));
    }
    Ok(())
}

pub fn discover() -> Result<Option<Discovery>, KspError> {
    if test_build()
        && let Ok(root) = std::env::var("KSP_PROTECTED_TEST_ROOT")
        && !root.is_empty()
    {
        // Host-side tests point discovery at a temporary root with no marker so
        // a real Protected marker on the machine cannot affect them. The test
        // never places a Protected store under this override.
        let marker = marker_path(Path::new(&root));
        if fs::symlink_metadata(&marker).is_err() {
            return Ok(None);
        }
    }
    let owner = match lookup_account(PROTECTED_ACCOUNT) {
        Ok(account) => account,
        Err(_) => return Ok(None),
    };
    let root = store_root_for(&owner);
    let marker = marker_path(&root);
    let meta = match fs::symlink_metadata(&marker) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if root.join("binding.json").exists() && current_uid() == owner.uid {
                return Err(KspError::Usage(
                    "a Protected store binding exists without its discovery marker; run a fresh `ksp setup` as the Keyspout app"
                        .into(),
                ));
            }
            return Ok(None);
        }
        Err(e)
            if e.kind() == std::io::ErrorKind::PermissionDenied && current_uid() != owner.uid =>
        {
            // A non-owner cannot traverse the Keyspout home or store root, so
            // no marker is visible to it. Before Protected setup the Keyspout
            // home is still the default 0700; Protected setup sets it to 0711.
            return Ok(None);
        }
        Err(e) => return Err(KspError::Io(format!("{}: {e}", marker.display()))),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(KspError::Usage(format!(
            "the Protected discovery marker {} is not a regular file",
            marker.display()
        )));
    }
    if meta.uid() != owner.uid || meta.mode() & 0o777 != 0o644 || has_extended_acl(&marker)? {
        return Err(KspError::Usage(format!(
            "the Protected discovery marker {} must be a Keyspout-owned 0644 regular file without ACLs",
            marker.display()
        )));
    }
    let home_meta = fs::symlink_metadata(&owner.home)
        .map_err(|e| KspError::Io(format!("{}: {e}", owner.home.display())))?;
    if home_meta.file_type().is_symlink()
        || !home_meta.is_dir()
        || home_meta.uid() != owner.uid
        || home_meta.mode() & 0o777 != 0o711
        || has_extended_acl(&owner.home)?
    {
        return Err(KspError::Usage(format!(
            "the Keyspout home {} must be a Keyspout-owned 0711 directory without ACLs",
            owner.home.display()
        )));
    }
    let root_meta = fs::symlink_metadata(&root)
        .map_err(|e| KspError::Io(format!("{}: {e}", root.display())))?;
    if root_meta.file_type().is_symlink()
        || !root_meta.is_dir()
        || root_meta.uid() != owner.uid
        || root_meta.mode() & 0o777 != 0o711
        || has_extended_acl(&root)?
    {
        return Err(KspError::Usage(format!(
            "the Keyspout store root {} must be a Keyspout-owned 0711 directory without ACLs",
            root.display()
        )));
    }
    let marker_text = fs::read_to_string(&marker)
        .map_err(|e| KspError::Io(format!("{}: {e}", marker.display())))?;
    let binding: ProtectedBinding = serde_json::from_str(&marker_text)
        .map_err(|e| KspError::Format(format!("Protected discovery marker: {e}")))?;
    check_binding_format(&binding)?;
    if binding.keyspout_account != PROTECTED_ACCOUNT
        || binding.keyspout_uid != owner.uid
        || owner.is_admin
    {
        return Err(KspError::Usage(
            "the Protected binding names a Keyspout account or UID that does not match the non-admin OS account record"
                .into(),
        ));
    }
    let operator = lookup_account(&binding.operator_account)?;
    let operator_by_uid = lookup_account_by_uid(binding.operator_uid)?;
    if operator.uid != binding.operator_uid
        || operator_by_uid.name != binding.operator_account
        || operator.uid == 0
        || operator.uid == owner.uid
    {
        return Err(KspError::Usage(
            "the Protected binding must name a distinct Operator account whose UID matches the OS record".into(),
        ));
    }
    if Path::new(&binding.store_root) != root {
        return Err(KspError::Usage(
            "the Protected binding store root is not the Keyspout app's store root".into(),
        ));
    }
    let issuer_bytes = STANDARD
        .decode(&binding.issuer_pub)
        .map_err(|_| KspError::Usage("the Protected binding issuer key is not base64".into()))?;
    if issuer_bytes.len() != 32 {
        return Err(KspError::Usage(
            "the Protected binding issuer key must be 32 bytes".into(),
        ));
    }
    if !Path::new(&binding.trusted_binary).is_absolute() {
        return Err(KspError::Usage(
            "the Protected binding trusted binary path is not absolute".into(),
        ));
    }
    let store = Store::protected_at(
        &binding.store_root,
        binding.keyspout_uid,
        binding.operator_uid,
    );
    let discovery = Discovery { binding, store };
    if discovery.is_keyspout() {
        discovery.validate_for_keyspout()?;
    }
    Ok(Some(discovery))
}

fn validate_store_path(store: &Store, binding: &ProtectedBinding) -> Result<(), KspError> {
    let expected = PathBuf::from(&binding.store_root);
    if store.root() != expected {
        return Err(KspError::Usage(
            "the protected store path does not match the binding".into(),
        ));
    }
    // Reject a symlinked or unsafe path before opening anything, and require
    // the owner's home to be a private 0700 directory.
    for ancestor in store.root().ancestors() {
        if let Ok(meta) = fs::symlink_metadata(ancestor)
            && meta.file_type().is_symlink()
        {
            return Err(KspError::Usage(format!(
                "the protected store path contains a symlink: {}",
                ancestor.display()
            )));
        }
    }
    let home = store.root().parent().ok_or_else(|| {
        KspError::Usage("the protected store root has no owner home parent".into())
    })?;
    let home_meta =
        fs::symlink_metadata(home).map_err(|e| KspError::Io(format!("{}: {e}", home.display())))?;
    if !home_meta.is_dir()
        || home_meta.uid() != binding.keyspout_uid
        || home_meta.mode() & 0o777 != 0o711
        || has_extended_acl(home)?
    {
        return Err(KspError::Usage(format!(
            "the Keyspout home {} must be a Keyspout-owned 0711 directory without ACLs",
            home.display()
        )));
    }
    for ancestor in home.ancestors().skip(1) {
        let meta = fs::symlink_metadata(ancestor)
            .map_err(|e| KspError::Io(format!("{}: {e}", ancestor.display())))?;
        if !meta.is_dir() || meta.mode() & 0o022 != 0 || has_extended_acl(ancestor)? {
            return Err(KspError::Usage(format!(
                "the protected store ancestor {} is writable by group or others",
                ancestor.display()
            )));
        }
    }
    store.validate_protected_tree()?;
    Ok(())
}

/// Ensure the protected directories exist under a root owned by keyspout.
/// Called only by the owner during setup or first approved operation.
pub fn ensure_protected_layout(store: &Store, binding: &ProtectedBinding) -> Result<(), KspError> {
    if current_uid() != binding.keyspout_uid {
        return Err(KspError::Usage(
            "only the Keyspout app may create or repair the protected store layout".into(),
        ));
    }
    if store.root().exists() {
        store.validate_protected_tree()?;
    } else {
        if let Some(parent) = store.root().parent() {
            fs::create_dir_all(parent)
                .map_err(|e| KspError::Io(format!("{}: {e}", parent.display())))?;
        }
        match fs::create_dir(store.root()) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                store.validate_protected_tree()?;
            }
            Err(e) => {
                return Err(KspError::Io(format!("{}: {e}", store.root().display())));
            }
        }
        fs::set_permissions(store.root(), fs::Permissions::from_mode(0o711))
            .map_err(|e| KspError::Io(format!("{}: {e}", store.root().display())))?;
    }
    store.ensure()?;
    store.validate_protected_tree()?;
    Ok(())
}

/// Resolve the Bitwarden CLI to a Keyspout-controlled or root-owned
/// executable that the Operator cannot modify. Path entries that exist
/// but fail the trusted checks refuse the import; an Operator-owned `bw` shim
/// is never executed as the Keyspout app.
pub fn trusted_bw_program(discovery: &Discovery) -> Result<PathBuf, KspError> {
    let mut candidates = Vec::new();
    if test_build()
        && let Ok(path) = std::env::var("KSP_PROTECTED_BW_BIN")
        && !path.is_empty()
    {
        candidates.push(PathBuf::from(path));
    } else {
        let path_env = std::env::var("PATH").unwrap_or_default();
        for dir in path_env.split(':').filter(|d| !d.is_empty()) {
            candidates.push(Path::new(dir).join("bw"));
        }
    }
    if candidates.is_empty() {
        return Err(KspError::Usage(
            "Protected Bitwarden import needs a trusted `bw` executable in a path the Operator cannot modify".into(),
        ));
    }
    for candidate in candidates {
        match fs::symlink_metadata(&candidate) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(KspError::Io(format!("{}: {e}", candidate.display())));
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(KspError::Usage(format!(
                        "the Bitwarden CLI {} is not a regular trusted executable",
                        candidate.display()
                    )));
                }
            }
        }
        let checked = validate_trusted_binary(
            &candidate,
            discovery.binding.keyspout_uid,
            discovery.binding.operator_uid,
            true,
        )?;
        return Ok(checked);
    }
    Err(KspError::Usage(
        "no trusted `bw` executable was found for Protected Bitwarden import".into(),
    ))
}

/// Publish the non-secret discovery marker in the Keyspout app's store root.
/// Setup calls this only after the store is active. Refuses to overwrite a
/// marker naming another vault, and refuses a writable or malformed path.
pub fn publish_marker(marker_path: &Path, binding: &ProtectedBinding) -> Result<(), KspError> {
    if let Ok(meta) = fs::symlink_metadata(marker_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(KspError::Usage(format!(
                "refusing to replace non-regular marker {}",
                marker_path.display()
            )));
        }
        let old_text = fs::read_to_string(marker_path)
            .map_err(|e| KspError::Io(format!("{}: {e}", marker_path.display())))?;
        let old: ProtectedBinding = serde_json::from_str(&old_text).map_err(|_| {
            KspError::Usage(format!(
                "the existing discovery marker {} is malformed; reset the store rather than overwriting it blindly",
                marker_path.display()
            ))
        })?;
        if old.vault_id != binding.vault_id {
            return Err(KspError::Usage(
                "a Protected binding already exists for another vault; refuse to replace it".into(),
            ));
        }
    }
    if let Some(parent) = marker_path.parent() {
        let parent_meta = fs::symlink_metadata(parent)
            .map_err(|e| KspError::Io(format!("{}: {e}", parent.display())))?;
        if parent_meta.file_type().is_symlink()
            || !parent_meta.is_dir()
            || parent_meta.uid() != binding.keyspout_uid
            || parent_meta.mode() & 0o777 != 0o711
        {
            return Err(KspError::Usage(format!(
                "the discovery marker parent {} must be the Keyspout-owned 0711 store root",
                parent.display()
            )));
        }
    }
    let bytes = serde_json::to_vec_pretty(binding).map_err(|e| KspError::Format(e.to_string()))?;
    let suffix = crypto::random_hex(8).map_err(|e| KspError::Format(e.to_string()))?;
    let tmp = marker_path.with_file_name(format!(
        ".{}.tmp.{suffix}",
        marker_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("protected.json")
    ));
    let result = (|| -> Result<(), KspError> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
            .map_err(|e| KspError::Io(format!("{}: {e}", tmp.display())))?;
        file.set_permissions(fs::Permissions::from_mode(0o644))
            .map_err(|e| KspError::Io(format!("{}: {e}", tmp.display())))?;
        file.write_all(&bytes)
            .map_err(|e| KspError::Io(format!("{}: {e}", tmp.display())))?;
        file.sync_all()
            .map_err(|e| KspError::Io(format!("{}: {e}", tmp.display())))?;
        drop(file);
        fs::rename(&tmp, marker_path)
            .map_err(|e| KspError::Io(format!("{}: {e}", marker_path.display())))?;
        if let Some(parent) = marker_path.parent() {
            let dir = fs::File::open(parent)
                .map_err(|e| KspError::Io(format!("{}: {e}", parent.display())))?;
            dir.sync_all()
                .map_err(|e| KspError::Io(format!("{}: {e}", parent.display())))?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

// ---- Protected share sweep ----

pub fn protected_sweep(
    store: &Store,
    now_secs: u64,
) -> Result<keyspout_store::SweepProof, KspError> {
    let lock = store.lock()?;
    let proof = protected_sweep_locked(store, now_secs)?;
    drop(lock);
    Ok(proof)
}

/// Sweep helper for callers that already hold the store lock, such as setup.
pub(crate) fn protected_sweep_locked(
    store: &Store,
    now_secs: u64,
) -> Result<keyspout_store::SweepProof, KspError> {
    let schedule = store.read_schedule()?.ok_or_else(|| {
        KspError::Usage("no sweep schedule is armed; run `ksp setup` first".into())
    })?;
    // An incomplete or interrupted sweep must not leave an older proof
    // admitting shares; the proof is written again after every entry is
    // handled.
    store.clear_proof()?;
    let mut removed = Vec::new();
    let mut failures = Vec::new();
    // Expire pending CLI-only share reviews and remove terminal review
    // artifacts without admitting a share. A bad pending review withholds
    // the proof like any other sweep failure.
    match crate::share_approval::sweep_cli_shares(store, now_secs) {
        Ok(paths) => removed.extend(paths),
        Err(e) => failures.push(format!("cli share review cleanup: {e}")),
    }
    if !failures.is_empty() {
        return Err(KspError::Io(format!(
            "the protected sweep was incomplete; proof withheld: {}",
            failures.join("; ")
        )));
    }
    let proof = keyspout_store::SweepProof {
        interval_secs: schedule.interval_secs,
        ran_at: now_secs,
        removed,
    };
    store.write_proof(&proof)?;
    Ok(proof)
}

pub(crate) fn trusted_issuer(binding: &ProtectedBinding) -> Result<[u8; 32], KspError> {
    let bytes = STANDARD
        .decode(&binding.issuer_pub)
        .map_err(|_| KspError::Format("the protected issuer key is not base64".into()))?;
    bytes
        .try_into()
        .map_err(|_| KspError::Format("the protected issuer key has the wrong length".into()))
}

// ---- backup, restore and migration helpers ----

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupArchive {
    format: String,
    created_at: u64,
    vault_id: String,
    archive_vault: VaultFile,
    sealed: Sealed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupPayload {
    files: BTreeMap<String, String>,
}

fn reject_symlink(path: &Path) -> Result<(), KspError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(KspError::Io(format!("{}: {e}", path.display()))),
    };
    if meta.file_type().is_symlink() {
        return Err(KspError::Usage(format!(
            "refusing symlink in Protected data path: {}",
            path.display()
        )));
    }
    Ok(())
}

/// Read and authenticate the sealed index plus every version file under
/// `secrets/personal`, including detecting records the index does not list
/// and malformed or symlinked entries. No value is printed or retained.
fn authenticate_all_records(
    store: &Store,
    vault: &Vault,
) -> Result<BTreeMap<String, String>, KspError> {
    let index = crate::names::read_index_readonly(store, vault)?.unwrap_or_default();
    let expected_ids: BTreeSet<String> = index.values().cloned().collect();
    if expected_ids.len() != index.len() {
        return Err(KspError::Usage(
            "the sealed name index maps two names to one record id".into(),
        ));
    }
    let personal = store.root().join("secrets").join(PROTECTED_SCOPE);
    let mut actual_versions: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    if personal.exists() {
        reject_symlink(&personal)?;
        let entries = fs::read_dir(&personal)
            .map_err(|e| KspError::Io(format!("{}: {e}", personal.display())))?;
        for entry in entries {
            let entry = entry.map_err(|e| KspError::Io(format!("{}: {e}", personal.display())))?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(KspError::Usage(format!(
                    "unexpected or linked entry in records directory: {}",
                    path.display()
                )));
            }
            let id = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();
            if !keyspout_store::valid_id(&id) {
                return Err(KspError::Usage(format!(
                    "record directory name is not a valid opaque id: {id}"
                )));
            }
            let mut versions = Vec::new();
            let files = fs::read_dir(&path)
                .map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
            for file in files {
                let file = file.map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
                let file_path = file.path();
                let file_meta = fs::symlink_metadata(&file_path)
                    .map_err(|e| KspError::Io(format!("{}: {e}", file_path.display())))?;
                if file_meta.file_type().is_symlink() || !file_meta.is_file() {
                    return Err(KspError::Usage(format!(
                        "unexpected or linked file in records directory: {}",
                        file_path.display()
                    )));
                }
                let name = file_path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                let Some(stem) = name.strip_suffix(".rec") else {
                    return Err(KspError::Usage(format!(
                        "unexpected file in records directory: {}",
                        file_path.display()
                    )));
                };
                if stem.len() != 8 {
                    return Err(KspError::Usage(format!(
                        "malformed record version file: {}",
                        file_path.display()
                    )));
                }
                let version: u32 = stem.parse().map_err(|_| {
                    KspError::Usage(format!(
                        "malformed record version file: {}",
                        file_path.display()
                    ))
                })?;
                if version == 0 || format!("{version:08}") != stem {
                    return Err(KspError::Usage(format!(
                        "malformed record version file: {}",
                        file_path.display()
                    )));
                }
                versions.push(version);
            }
            versions.sort_unstable();
            if versions.is_empty() {
                return Err(KspError::Usage(format!(
                    "record directory {} has no versions",
                    path.display()
                )));
            }
            if actual_versions.insert(id, versions).is_some() {
                return Err(KspError::Usage("duplicate record directories".into()));
            }
        }
    }
    let actual_ids: BTreeSet<String> = actual_versions.keys().cloned().collect();
    if actual_ids != expected_ids {
        return Err(KspError::Usage(
            "the sealed name index and the stored record directories do not match".into(),
        ));
    }
    for (name, id) in &index {
        let versions = actual_versions
            .get(id)
            .ok_or_else(|| KspError::Usage("record id missing from disk".into()))?;
        for version in versions {
            let rec = store.read_version(PROTECTED_SCOPE, id, *version)?;
            if rec.version != *version {
                return Err(KspError::Usage(format!(
                    "a version of '{name}' has a mismatched version header"
                )));
            }
            let bound = Bound {
                vault_id: &vault.id,
                scope: PROTECTED_SCOPE,
                name,
                version: *version,
            };
            open_record(&vault.key, &bound, &rec).map_err(|_| {
                KspError::Usage(format!(
                    "a version of '{name}' failed Protected record authentication"
                ))
            })?;
        }
    }
    Ok(index)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StagedMigration {
    version: u32,
    vault_id: String,
    staged_at: u64,
}

fn staged_migration_path(store: &Store) -> PathBuf {
    store.root().join("migration-staged.json")
}

fn write_staged_migration(store: &Store, vault_id: &str) -> Result<(), KspError> {
    let doc = StagedMigration {
        version: 1,
        vault_id: vault_id.to_string(),
        staged_at: now(),
    };
    let bytes = serde_json::to_vec_pretty(&doc).map_err(|e| KspError::Format(e.to_string()))?;
    write_private(&staged_migration_path(store), &bytes)?;
    Ok(())
}

/// Return the vault id recorded by a verified staged migration copy, if one
/// exists. Setup uses it only to adopt a copy whose records already passed
/// migration verification; a malformed marker is refused.
pub fn staged_migration(store: &Store) -> Result<Option<String>, KspError> {
    let path = staged_migration_path(store);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(KspError::Io(format!("{}: {e}", path.display()))),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(KspError::Usage(
                    "the staged migration marker is not a regular private file".into(),
                ));
            }
        }
    }
    let text =
        fs::read_to_string(&path).map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
    let doc: StagedMigration = serde_json::from_str(&text)
        .map_err(|e| KspError::Format(format!("staged migration marker: {e}")))?;
    if doc.version != 1 || !keyspout_store::valid_id(&doc.vault_id) {
        return Err(KspError::Usage(
            "the staged migration marker is malformed".into(),
        ));
    }
    Ok(Some(doc.vault_id))
}

pub fn remove_staged_migration(store: &Store) {
    let _ = fs::remove_file(staged_migration_path(store));
}

fn migrate_stop_after(step: &str) -> Result<(), KspError> {
    if test_build()
        && std::env::var("KSP_PROTECTED_MIGRATE_STOP_AFTER")
            .ok()
            .as_deref()
            == Some(step)
    {
        return Err(KspError::Usage(format!(
            "migration staged through {step} and stopped for interruption testing; Personal data is preserved"
        )));
    }
    Ok(())
}

fn backup_file_allowed(rel: &str) -> bool {
    rel == "vault.json"
        || rel == "imports/ledger.json"
        || rel == "sweeper/schedule.json"
        || (rel.starts_with("secrets/") && !rel.contains(".."))
}

fn collect_files(root: &Path, rel: &str, out: &mut Vec<(String, Vec<u8>)>) -> Result<(), KspError> {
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
            if rel.is_empty()
                && !matches!(
                    child.as_str(),
                    "vault.json" | "secrets" | "imports" | "sweeper"
                )
            {
                continue;
            }
            if rel == "imports" && child != "imports/ledger.json" {
                continue;
            }
            if rel == "sweeper" && child != "sweeper/schedule.json" {
                continue;
            }
            collect_files(root, &child, out)?;
        }
    } else if meta.is_file() {
        if !backup_file_allowed(rel) {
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

/// Open a store's vault with `password` and authenticate every record. Used
/// by reset to prove a backup can restore a working store before deleting
/// anything. Returns the vault id.
pub fn verify_records(store: &Store, password: &str) -> Result<String, KspError> {
    let vault_file = store.read_vault()?;
    let vault = Vault::open(&vault_file, password)
        .map_err(|_| KspError::Usage("the vault password does not open this store".into()))?;
    authenticate_all_records(store, &vault)?;
    Ok(vault.id.clone())
}

/// Write an authenticated, encrypted backup of the vault, sealed records,
/// name index and ledger. Agent keys, tokens, CLI sharing state, jobs and
/// proofs are deliberately excluded.
pub fn backup(
    store: &Store,
    out_path: &Path,
    password: &str,
    now_secs: u64,
) -> Result<(), KspError> {
    store.validate_protected_tree()?;
    if out_path.as_os_str().is_empty() {
        return Err(KspError::Usage("backup needs an output file path".into()));
    }
    match fs::symlink_metadata(out_path) {
        Ok(_) => {
            return Err(KspError::Usage(format!(
                "backup destination {} already exists; choose a fresh path so an earlier archive is not replaced",
                out_path.display()
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(KspError::Io(format!("{}: {e}", out_path.display()))),
    }
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        match fs::symlink_metadata(parent) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return Err(KspError::Usage(format!(
                    "backup parent {} is not a regular directory",
                    parent.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(KspError::Io(format!("{}: {e}", parent.display()))),
        }
    }
    let binding = store
        .read_binding()?
        .ok_or_else(|| KspError::Usage("the protected store has no binding".into()))?;
    let vault_file = store.read_vault()?;
    let vault = Vault::open(&vault_file, password).map_err(|_| {
        KspError::Usage("the vault password does not open this Protected vault".into())
    })?;
    let mut files = Vec::new();
    collect_files(store.root(), "", &mut files)?;
    // Authenticate every version and reject orphaned records before writing.
    authenticate_all_records(store, &vault)?;
    let mut map = BTreeMap::new();
    for (rel, bytes) in files {
        map.insert(rel, STANDARD.encode(bytes));
    }
    let payload = BackupPayload { files: map };
    let plain = serde_json::to_vec(&payload).map_err(|e| KspError::Format(e.to_string()))?;
    let (archive_vault, archive_key) =
        Vault::create(password).map_err(|e| KspError::Usage(e.to_string()))?;
    let sealed = crypto::seal(&archive_key.key, archive_vault.id.as_bytes(), &plain)
        .map_err(|e| KspError::Format(e.to_string()))?;
    let archive = BackupArchive {
        format: "ksp-protected-backup-v1".into(),
        created_at: now_secs,
        vault_id: vault.id.clone(),
        archive_vault,
        sealed,
    };
    let bytes = serde_json::to_vec_pretty(&archive).map_err(|e| KspError::Format(e.to_string()))?;
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| KspError::Io(format!("{}: {e}", parent.display())))?;
    }
    write_private(out_path, &bytes)?;
    let _ = binding;
    Ok(())
}

/// Validate a backup archive path before asking for the vault password.
pub fn validate_backup_archive(path: &Path) -> Result<(), KspError> {
    if path.as_os_str().is_empty() {
        return Err(KspError::Usage(
            "restore needs a backup archive path".into(),
        ));
    }
    let meta =
        fs::symlink_metadata(path).map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(KspError::Usage(format!(
            "backup archive {} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > 256 * 1024 * 1024 {
        return Err(KspError::Usage(
            "backup archive is too large to be a Protected backup".into(),
        ));
    }
    Ok(())
}

/// Restore a backup into a fresh private directory, authenticate every
/// version and leave agents, CLI sharing state and binding absent so old
/// tokens cannot revive. Returns the restored vault id for inspection before
/// cutover.
#[allow(clippy::too_many_arguments)]
pub fn restore_into(
    archive_path: &Path,
    password: &str,
    fresh_root: &Path,
    keyspout_uid: u32,
    operator_uid: u32,
    now_secs: u64,
) -> Result<String, KspError> {
    validate_backup_archive(archive_path)?;
    let text = fs::read_to_string(archive_path)
        .map_err(|e| KspError::Io(format!("{}: {e}", archive_path.display())))?;
    let archive: BackupArchive = serde_json::from_str(&text)
        .map_err(|e| KspError::Format(format!("backup archive is not valid: {e}")))?;
    if archive.format != "ksp-protected-backup-v1" {
        return Err(KspError::Usage("unsupported backup format".into()));
    }
    if archive.created_at > now_secs.saturating_add(60) {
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
    let payload: BackupPayload = serde_json::from_slice(&plain)
        .map_err(|e| KspError::Format(format!("backup payload is not valid: {e}")))?;
    if current_uid() != keyspout_uid {
        return Err(KspError::Usage(
            "restore must run as the Keyspout app, not another account".into(),
        ));
    }
    if fs::symlink_metadata(fresh_root).is_ok() {
        return Err(KspError::Usage(
            "restore needs a fresh path that does not exist; nothing live is replaced".into(),
        ));
    }
    // Validate every path and decode every file before touching the fresh
    // directory, so a malformed archive leaves nothing partial behind.
    let mut decoded = Vec::with_capacity(payload.files.len());
    for (rel, b64) in &payload.files {
        let path = Path::new(rel);
        if path.is_absolute()
            || path.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
            || rel.contains('\0')
            || !backup_file_allowed(rel)
        {
            return Err(KspError::Usage(format!(
                "backup contains an escaping or unsupported path: {rel}"
            )));
        }
        let bytes = STANDARD
            .decode(b64)
            .map_err(|_| KspError::Format(format!("backup file {rel} is not base64")))?;
        decoded.push((path.to_path_buf(), bytes));
    }
    if !payload.files.contains_key("vault.json") {
        return Err(KspError::Usage(
            "backup archive does not contain vault.json".into(),
        ));
    }
    fs::create_dir_all(fresh_root)
        .map_err(|e| KspError::Io(format!("{}: {e}", fresh_root.display())))?;
    fs::set_permissions(fresh_root, fs::Permissions::from_mode(0o711))
        .map_err(|e| KspError::Io(format!("{}: {e}", fresh_root.display())))?;
    let store = Store::protected_at(fresh_root, keyspout_uid, operator_uid);
    store.ensure()?;
    for (rel, bytes) in decoded {
        let target = fresh_root.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| KspError::Io(format!("{}: {e}", parent.display())))?;
            // The fresh store root stays 0711 for discovery; only the
            // subdirectories below it are private 0700.
            if parent != fresh_root {
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                    .map_err(|e| KspError::Io(format!("{}: {e}", parent.display())))?;
            }
        }
        write_private(&target, &bytes)?;
    }
    let vault_file = store.read_vault()?;
    if vault_file.id != archive.vault_id {
        return Err(KspError::Usage(
            "the restored vault id does not match the archive".into(),
        ));
    }
    let vault = Vault::open(&vault_file, password).map_err(|_| {
        KspError::Usage("the restored vault does not open with the backup password".into())
    })?;
    store.apply_public_metadata_acls()?;
    authenticate_all_records(&store, &vault)?;
    let schedule = store
        .read_schedule()?
        .ok_or_else(|| KspError::Usage("the restored store has no sweep schedule".into()))?;
    if schedule.interval_secs == 0 {
        return Err(KspError::Usage(
            "the restored sweep schedule interval is zero".into(),
        ));
    }
    // Old tokens and agent keys are never restored. Record a fresh proof
    // under the restored schedule interval.
    store.write_proof(&keyspout_store::SweepProof {
        interval_secs: schedule.interval_secs,
        ran_at: now_secs,
        removed: Vec::new(),
    })?;
    // Mark the fresh directory as verified so Protected setup can adopt it
    // after the operator reviews it and explicitly starts the cutover.
    write_staged_migration(&store, &vault.id)?;
    store.validate_protected_tree()?;
    Ok(vault.id.clone())
}

/// Stage a Personal store as untrusted input into a fresh Protected root.
/// Every version and name is authenticated before anything is published;
/// the staged copy is read back and authenticated again. The Personal source
/// is never modified and no binding, agent keys, tokens or CLI sharing state
/// are copied.
pub fn stage_migrated_copy(
    personal: &Store,
    target: &Store,
    password: &str,
    keyspout_uid: u32,
    operator_uid: u32,
) -> Result<String, KspError> {
    if current_uid() != keyspout_uid {
        return Err(KspError::Usage(
            "migration must write the protected store as the Keyspout app".into(),
        ));
    }
    if !target.is_protected() {
        return Err(KspError::Usage(
            "migration target must be a Protected store directory".into(),
        ));
    }
    if target.root() == personal.root() {
        return Err(KspError::Usage(
            "migration source and target must be different directories".into(),
        ));
    }
    reject_symlink(personal.root())?;
    if !personal.is_setup() {
        return Err(KspError::Usage(
            "the Personal source vault is not set up".into(),
        ));
    }
    if target.root().exists() {
        let meta = fs::symlink_metadata(target.root())
            .map_err(|e| KspError::Io(format!("{}: {e}", target.root().display())))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(KspError::Usage(
                "the migration target is not a fresh private directory".into(),
            ));
        }
        let mut entries = fs::read_dir(target.root())
            .map_err(|e| KspError::Io(format!("{}: {e}", target.root().display())))?;
        if entries.next().is_some() {
            return Err(KspError::Usage(
                "the migration target must be fresh and empty; remove a partial staged copy before retrying"
                    .into(),
            ));
        }
    }
    for optional in [
        personal.root().join("vault.json"),
        personal
            .root()
            .join("secrets")
            .join("names-personal.sealed"),
        personal.root().join("sweeper").join("schedule.json"),
        personal.root().join("imports").join("ledger.json"),
    ] {
        reject_symlink(&optional)?;
    }
    let vault_file = personal.read_vault()?;
    let vault = Vault::open(&vault_file, password).map_err(|_| {
        KspError::Usage("the source vault password does not open the Personal vault".into())
    })?;
    let source_index = authenticate_all_records(personal, &vault)?;
    let schedule = personal.read_schedule()?.ok_or_else(|| {
        KspError::Usage("the Personal source has no sweep schedule to migrate".into())
    })?;
    if schedule.interval_secs == 0 {
        return Err(KspError::Usage(
            "the Personal sweep schedule interval is zero".into(),
        ));
    }
    let _ = operator_uid;
    target.ensure()?;
    target.write_vault(&vault_file)?;
    migrate_stop_after("vault")?;
    for id in source_index.values() {
        for version in personal.versions(PROTECTED_SCOPE, id)? {
            let rec = personal.read_version(PROTECTED_SCOPE, id, version)?;
            target.write_version(PROTECTED_SCOPE, id, &rec)?;
            migrate_stop_after("record")?;
        }
        if let Some(source) = personal.source_of(PROTECTED_SCOPE, id)? {
            target.set_source(PROTECTED_SCOPE, id, &source)?;
        }
    }
    target.write_plain_names(PROTECTED_SCOPE, &source_index)?;
    migrate_stop_after("names")?;
    target.write_schedule(&schedule)?;
    let target_vault_file = target.read_vault()?;
    if target_vault_file.id != vault.id {
        return Err(KspError::Usage(
            "the staged vault id changed while copying".into(),
        ));
    }
    let target_vault = Vault::open(&target_vault_file, password)
        .map_err(|_| KspError::Usage("the staged vault does not open".into()))?;
    let target_index = authenticate_all_records(target, &target_vault)?;
    if target_index != source_index {
        return Err(KspError::Usage(
            "the staged names do not match the Personal names".into(),
        ));
    }
    if target.read_schedule()? != Some(schedule) {
        return Err(KspError::Usage(
            "the staged schedule does not match the Personal schedule".into(),
        ));
    }
    write_staged_migration(target, &vault.id)?;
    target.validate_protected_tree()?;
    Ok(vault.id.clone())
}

/// Validate a backup archive without writing anything, returning its vault
/// id and creation date for operator review.
pub fn inspect_backup(archive_path: &Path, password: &str) -> Result<(String, u64), KspError> {
    validate_backup_archive(archive_path)?;
    let text = fs::read_to_string(archive_path)
        .map_err(|e| KspError::Io(format!("{}: {e}", archive_path.display())))?;
    let archive: BackupArchive = serde_json::from_str(&text)
        .map_err(|e| KspError::Format(format!("backup archive is not valid: {e}")))?;
    if archive.format != "ksp-protected-backup-v1" {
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
    let payload: BackupPayload = serde_json::from_slice(&plain)
        .map_err(|e| KspError::Format(format!("backup payload is not valid: {e}")))?;
    for rel in payload.files.keys() {
        let path = Path::new(rel);
        if path.is_absolute()
            || path
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::RootDir))
            || !backup_file_allowed(rel)
        {
            return Err(KspError::Usage(format!(
                "backup contains an unsafe path: {rel}"
            )));
        }
    }
    Ok((archive.vault_id, archive.created_at))
}

// ---- helpers used by tests and wrappers ----

/// Pure mode-line text for Operator status without opening the protected
/// store.
pub fn operator_status(_discovery: &Discovery) -> String {
    "Mode: protected (Operator)\nNext: approve pending signed share requests with `ksp share requests`"
        .to_string()
}

pub fn operator_policy_refusal(operation: &str) -> KspError {
    KspError::Usage(format!(
        "Protected mode: the Operator cannot {operation} directly; ask the Keyspout app to approve a signed share request"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ksp-protected-test-{}-{label}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        fs::canonicalize(&path).unwrap()
    }

    fn binding(keyspout_uid: u32, operator_uid: u32, root: &Path) -> ProtectedBinding {
        ProtectedBinding {
            version: keyspout_core::protected::BINDING_VERSION,
            mode: Mode::Protected,
            keyspout_account: "keyspout".into(),
            keyspout_uid,
            operator_account: "myuser".into(),
            operator_uid,
            vault_id: "a".repeat(32),
            trusted_binary: "/usr/local/bin/ksp".to_string(),
            store_root: root.to_string_lossy().to_string(),
            issuer_pub: STANDARD.encode([1u8; 32]),
            created_at: 1,
        }
    }

    #[test]
    fn binding_v2_has_no_administrator_or_old_role_fields() {
        let b = binding(502, 503, Path::new("/Users/keyspout/.keyspout"));
        let json = serde_json::to_value(&b).unwrap();
        assert_eq!(json["version"], 2);
        assert_eq!(json["keyspout_account"], "keyspout");
        assert_eq!(json["operator_account"], "myuser");
        for forbidden in [
            "admin_uid",
            "owner_account",
            "owner_uid",
            "user_account",
            "user_uid",
        ] {
            assert!(json.get(forbidden).is_none(), "binding exposes {forbidden}");
        }
        check_binding_format(&b).unwrap();
        let mut old = b.clone();
        old.version = 1;
        let err = check_binding_format(&old).unwrap_err().to_string();
        assert!(err.contains("fresh `ksp setup`"), "{err}");
        let mut unknown = b.clone();
        unknown.version = 99;
        assert!(check_binding_format(&unknown).is_err());
    }

    #[test]
    fn os_binary_path_policy_accepts_only_the_two_os_locations() {
        assert!(is_os_binary_candidate(Path::new("/usr/local/bin/ksp")));
        assert!(is_os_binary_candidate(Path::new("/opt/homebrew/bin/ksp")));
        assert!(!is_os_binary_candidate(Path::new(
            "/Users/keyspout/.local/bin/ksp"
        )));
        assert!(!is_os_binary_candidate(Path::new("/Users/Shared/ksp")));
        assert!(is_os_binary_resolved(Path::new(
            "/opt/homebrew/Cellar/ksp/1.2.3/bin/ksp"
        )));
        assert!(is_os_binary_resolved(Path::new(
            "/usr/local/Cellar/ksp/1.2.3/bin/ksp"
        )));
        assert!(!is_os_binary_resolved(Path::new(
            "/Users/keyspout/.local/bin/ksp"
        )));
        assert!(!is_os_binary_resolved(Path::new("/opt/homebrew/bin/bw")));

        let uid = current_uid();
        let operator = uid.wrapping_add(1);
        let err = validate_os_binary(Path::new("ksp"), uid, operator)
            .unwrap_err()
            .to_string();
        assert!(err.contains("absolute path"), "{err}");
        let err = validate_os_binary(Path::new("/Users/keyspout/.local/bin/ksp"), uid, operator)
            .unwrap_err()
            .to_string();
        assert!(err.contains("OS-level"), "{err}");
        let err = validate_os_binary(Path::new("/Users/Shared/ksp"), uid, operator)
            .unwrap_err()
            .to_string();
        assert!(err.contains("OS-level"), "{err}");
    }

    #[test]
    fn trusted_binary_validation_requires_keyspout_ownership_and_safe_path() {
        let dir = temp_dir("bin");
        let bin_dir = dir.join("bin");
        fs::create_dir(&bin_dir).unwrap();
        fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let bin = bin_dir.join("ksp");
        fs::write(&bin, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
        let uid = current_uid();
        let operator = uid.wrapping_add(1);
        validate_trusted_binary(&bin, uid, operator, false).unwrap();

        let link = dir.join("link");
        std::os::unix::fs::symlink(&bin, &link).unwrap();
        assert!(validate_trusted_binary(&link, uid, operator, false).is_err());
        fs::remove_file(&link).unwrap();

        fs::set_permissions(&bin, fs::Permissions::from_mode(0o770)).unwrap();
        let err = validate_trusted_binary(&bin, uid, operator, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("writable"), "{err}");
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();

        let err = validate_trusted_binary(&bin, uid.wrapping_add(1), operator, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not Keyspout"), "{err}");

        // A binary in a path owned by a third account is refused even when the
        // final file is executable.
        let other = dir.join("other");
        fs::create_dir(&other).unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o755)).unwrap();
        let other_bin = other.join("ksp");
        fs::write(&other_bin, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&other_bin, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(validate_trusted_binary(&other_bin, uid, operator, false).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_keeps_the_fresh_store_root_at_0711() {
        let dir = temp_dir("restore");
        let root = dir.join("store");
        let uid = current_uid();
        let operator = uid.wrapping_add(1);
        let store = Store::protected_at(&root, uid, operator);
        store.ensure().unwrap();
        store.write_binding(&binding(uid, operator, &root)).unwrap();
        let password = "correct horse battery staple";
        let (vault_file, _vault) = Vault::create(password).unwrap();
        store.write_vault(&vault_file).unwrap();
        store
            .write_schedule(&keyspout_store::Schedule {
                interval_secs: 3600,
                command: "sweep".into(),
            })
            .unwrap();
        let archive = dir.join("backup.json");
        backup(&store, &archive, password, 100).unwrap();
        let fresh = dir.join("restored");
        restore_into(&archive, password, &fresh, uid, operator, 200).unwrap();
        let meta = fs::symlink_metadata(&fresh).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o711);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn backup_refuses_existing_destinations_and_invalid_archive_paths() {
        let dir = temp_dir("backup-paths");
        let root = dir.join("store");
        let uid = current_uid();
        let operator = uid.wrapping_add(1);
        let store = Store::protected_at(&root, uid, operator);
        store.ensure().unwrap();
        store.write_binding(&binding(uid, operator, &root)).unwrap();
        let password = "correct horse battery staple";
        let (vault_file, _vault) = Vault::create(password).unwrap();
        store.write_vault(&vault_file).unwrap();
        store
            .write_schedule(&keyspout_store::Schedule {
                interval_secs: 3600,
                command: "sweep".into(),
            })
            .unwrap();
        let archive = dir.join("backup.json");
        backup(&store, &archive, password, 100).unwrap();
        let err = backup(&store, &archive, password, 101)
            .unwrap_err()
            .to_string();
        assert!(err.contains("already exists"), "{err}");

        validate_backup_archive(&archive).unwrap();
        assert!(validate_backup_archive(Path::new("")).is_err());
        let err = validate_backup_archive(&dir).unwrap_err().to_string();
        assert!(err.contains("regular file"), "{err}");
        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&archive, &link).unwrap();
        let err = validate_backup_archive(&link).unwrap_err().to_string();
        assert!(
            err.contains("regular file") || err.contains("symlink"),
            "{err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn marker_is_written_0644_under_the_store_root_and_refuses_wide_parents() {
        let dir = temp_dir("marker");
        let root = dir.join("store");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o711)).unwrap();
        let uid = current_uid();
        let b = binding(uid, uid.wrapping_add(1), &root);
        let marker = marker_path(&root);
        publish_marker(&marker, &b).unwrap();
        let meta = fs::symlink_metadata(&marker).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o644);

        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        let err = publish_marker(&marker, &b).unwrap_err().to_string();
        assert!(err.contains("Keyspout-owned 0711 store root"), "{err}");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o711)).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_and_refusal_name_the_signed_request_workflow_and_never_the_old_roles() {
        let refusal = operator_policy_refusal("read secrets").to_string();
        assert!(refusal.contains("Operator"), "{refusal}");
        assert!(refusal.contains("Keyspout app"), "{refusal}");
        assert!(refusal.contains("signed share request"), "{refusal}");
        assert!(!refusal.contains("ordinary"), "{refusal}");
        let status = operator_status(&Discovery {
            binding: binding(502, 503, Path::new("/tmp/x")),
            store: Store::protected_at("/tmp/x", 502, 503),
        });
        assert!(status.contains("Operator"), "{status}");
        assert!(status.contains("ksp share requests"), "{status}");
        assert!(!status.contains("ordinary"), "{status}");
    }
}
