//! The on-disk store: one directory, file permissions as the boundary, and
//! one trait shape a remote backend can implement later.
//!
//! Layout under the home (default `~/.keyspout`, override `KSP_HOME`):
//!
//! ```text
//! vault.json                     the wrapped content key
//! agents/<name>/recipient.key              an agent's key pair (0600)
//! secrets/<scope>/<name>/<v>.rec one sealed version
//! imports/ledger.json            which source a name came from
//! sweeper/schedule.json          the declared sweep interval
//! sweeper/proof.json             the last sweep that actually ran
//! shares/<name>-<agent>.ksp      a token minted by the UI
//! ```

use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use keyspout_core::agent::AgentKeyFile;
use keyspout_core::names::{decode_plain_names, encode_plain_names};
use keyspout_core::protected::{Mode, ProtectedBinding};
use keyspout_core::record::RecordFile;
use keyspout_core::share::AgentEnrollment;
use keyspout_core::vault::VaultFile;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod platform;
pub use platform::{
    AclEntry, acl_entries, acl_is_exact, grant_acl, has_extended_acl, public_read_acl_ok,
};

/// Something went wrong reading or writing the store.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("{0}")]
    Io(String),
    #[error("the store at {0} is not set up; run `ksp setup`")]
    NotSetUp(PathBuf),
    #[error("no secret named '{0}'")]
    NoSecret(String),
    #[error("an agent named '{0}' does not exist")]
    NoAgent(String),
    #[error("'{0}' is not a valid secret name: use letters, digits, '_', '-' or '.'")]
    BadName(String),
    #[error("the stored file {0} is not valid: {1}")]
    Corrupt(PathBuf, String),
    #[error("the protected store {0} is unsafe: {1}")]
    Unsafe(PathBuf, String),
    #[error("could not acquire the store lock: {0}")]
    Lock(String),
}

fn io(path: &Path) -> impl Fn(std::io::Error) -> StoreError + '_ {
    move |e| StoreError::Io(format!("{}: {e}", path.display()))
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// The store root and, for Protected mode, the OS identities that own it.
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
    protected: Option<ProtectedPolicy>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProtectedPolicy {
    keyspout_uid: u32,
    operator_uid: u32,
}

/// A held cross-process lock. Dropping it removes the lock file.
pub struct StoreLock {
    path: PathBuf,
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// What a listing shows about one secret. Never a value.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretInfo {
    pub scope: String,
    pub name: String,
    pub latest_version: u32,
    pub versions: u32,
    pub created_at: u64,
    pub source: Option<String>,
}

/// One agent's public view.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentInfo {
    pub name: String,
    pub public: String,
    pub created_at: u64,
}

/// The sweep schedule the user or setup declared.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Schedule {
    pub interval_secs: u64,
    /// The declared command, for the record.
    pub command: String,
}

/// The proof that one sweep ran.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SweepProof {
    pub interval_secs: u64,
    pub ran_at: u64,
    /// Full paths a sweep removed. Paths, never values.
    pub removed: Vec<String>,
}

impl Store {
    /// Open a store at a root. The root need not exist yet.
    pub fn at(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            protected: None,
        }
    }

    /// Open a Protected mode store whose root must be owned by the Keyspout
    /// app (`keyspout_uid`) and served to the Operator (`operator_uid`).
    pub fn protected_at(root: impl Into<PathBuf>, keyspout_uid: u32, operator_uid: u32) -> Self {
        Self {
            root: root.into(),
            protected: Some(ProtectedPolicy {
                keyspout_uid,
                operator_uid,
            }),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn is_protected(&self) -> bool {
        self.protected.is_some()
    }

    pub fn protected_policy(&self) -> Option<(u32, u32)> {
        self.protected.map(|p| (p.keyspout_uid, p.operator_uid))
    }

    /// Validate the Protected root and every existing entry before a command
    /// acts. This rejects symlinks, special files, wrong ownership and any
    /// group/other permission bits or an extended ACL instead of repairing the tree.
    pub fn validate_protected_tree(&self) -> Result<(), StoreError> {
        let Some(policy) = self.protected else {
            return Ok(());
        };
        let root_meta = fs::symlink_metadata(&self.root).map_err(io(&self.root))?;
        if !root_meta.is_dir() {
            return Err(StoreError::Unsafe(
                self.root.clone(),
                "the store root is not a directory".into(),
            ));
        }
        if root_meta.uid() != policy.keyspout_uid {
            return Err(StoreError::Unsafe(
                self.root.clone(),
                format!(
                    "the store root is owned by UID {}, expected {}",
                    root_meta.uid(),
                    policy.keyspout_uid
                ),
            ));
        }
        if root_meta.mode() & 0o777 != 0o711 {
            return Err(StoreError::Unsafe(
                self.root.clone(),
                format!(
                    "the store root mode is {:o}, expected 0711",
                    root_meta.mode() & 0o777
                ),
            ));
        }
        if platform::has_extended_acl(&self.root)? {
            return Err(StoreError::Unsafe(
                self.root.clone(),
                "extended ACLs are not allowed on the protected store".into(),
            ));
        }
        self.walk_protected(&self.root, policy, true)?;
        Ok(())
    }

    fn walk_protected(
        &self,
        path: &Path,
        policy: ProtectedPolicy,
        is_root: bool,
    ) -> Result<(), StoreError> {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(io(path)(e)),
        };
        if meta.file_type().is_symlink() {
            return Err(StoreError::Unsafe(
                path.to_path_buf(),
                "symlinks are not allowed in the protected store".into(),
            ));
        }
        if meta.uid() != policy.keyspout_uid {
            return Err(StoreError::Unsafe(
                path.to_path_buf(),
                format!(
                    "{} is owned by UID {}, expected {}",
                    path.display(),
                    meta.uid(),
                    policy.keyspout_uid
                ),
            ));
        }
        let marker_name = keyspout_core::protected::MARKER_FILE;
        let is_marker = path == self.root.join(marker_name);
        // Protected files are private data without execute bits.
        let expected_mode = if is_root {
            0o711
        } else if is_marker {
            0o644
        } else if meta.is_dir() {
            0o700
        } else {
            0o600
        };
        if meta.mode() & 0o777 != expected_mode {
            return Err(StoreError::Unsafe(
                path.to_path_buf(),
                format!(
                    "{} has mode {:o}; expected {:04o} for protected data",
                    path.display(),
                    meta.mode() & 0o777,
                    expected_mode
                ),
            ));
        }
        let public_capable = (meta.is_dir() && self.is_public_readable_dir(path))
            || (meta.is_file() && self.is_public_readable_file(path));
        if public_capable {
            if !platform::public_read_acl_ok(path, meta.is_dir(), false)? {
                return Err(StoreError::Unsafe(
                    path.to_path_buf(),
                    "an unexpected extended ACL is attached to a public metadata path".into(),
                ));
            }
        } else if platform::has_extended_acl(path)? {
            return Err(StoreError::Unsafe(
                path.to_path_buf(),
                "extended ACLs are not allowed on the protected store".into(),
            ));
        }
        if meta.is_dir() {
            for entry in fs::read_dir(path).map_err(io(path))? {
                let entry = entry.map_err(io(path))?;
                self.walk_protected(&entry.path(), policy, false)?;
            }
        } else if !meta.is_file() {
            return Err(StoreError::Unsafe(
                path.to_path_buf(),
                "special files are not allowed in the protected store".into(),
            ));
        }
        Ok(())
    }

    /// Acquire the one writer lock for the store. The lock is held until the
    /// returned guard drops.
    pub fn lock(&self) -> Result<StoreLock, StoreError> {
        if let Some(policy) = self.protected {
            let meta = match fs::symlink_metadata(&self.root) {
                Ok(meta) => meta,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(StoreError::Unsafe(
                        self.root.clone(),
                        "the protected store root does not exist".into(),
                    ));
                }
                Err(e) => return Err(io(&self.root)(e)),
            };
            if meta.file_type().is_symlink()
                || !meta.is_dir()
                || meta.uid() != policy.keyspout_uid
                || meta.mode() & 0o777 != 0o711
            {
                return Err(StoreError::Unsafe(
                    self.root.clone(),
                    "the protected store root is not a Keyspout-owned 0711 directory".into(),
                ));
            }
        } else {
            fs::create_dir_all(&self.root).map_err(io(&self.root))?;
        }
        let path = self.root.join(".lock");
        let started = Instant::now();
        let guard = loop {
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&path)
            {
                Ok(file) => {
                    file.set_permissions(fs::Permissions::from_mode(0o600))
                        .map_err(io(&path))?;
                    break StoreLock { path: path.clone() };
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if started.elapsed() > Duration::from_secs(15) {
                        return Err(StoreError::Lock(path.display().to_string()));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(io(&path)(e)),
            }
        };
        if self.protected.is_some()
            && let Err(e) = self.validate_protected_tree()
        {
            drop(guard);
            return Err(e);
        }
        Ok(guard)
    }

    pub fn write_binding(&self, binding: &ProtectedBinding) -> Result<(), StoreError> {
        write_json_private(&self.binding_path(), binding)
    }

    pub fn read_binding(&self) -> Result<Option<ProtectedBinding>, StoreError> {
        let path = self.binding_path();
        if !path.is_file() {
            return Ok(None);
        }
        let binding: ProtectedBinding = read_json(&path)?;
        if binding.mode != Mode::Protected {
            return Err(StoreError::Corrupt(
                path,
                "the binding does not describe Protected mode".into(),
            ));
        }
        Ok(Some(binding))
    }

    pub fn binding_path(&self) -> PathBuf {
        self.root.join("binding.json")
    }

    /// Create the directory tree with private permissions. A Protected store
    /// never repairs an existing unsafe directory.
    pub fn ensure(&self) -> Result<(), StoreError> {
        if self.protected.is_some() && self.root.exists() {
            self.validate_protected_tree()?;
        }
        for dir in [
            self.root.clone(),
            self.root.join("agents"),
            self.root.join("secrets"),
            self.root.join("secrets").join("personal"),
            self.root.join("imports"),
            self.root.join("sweeper"),
            self.root.join("shares"),
        ] {
            let mode = if dir == self.root { 0o711 } else { 0o700 };
            if self.protected.is_some() && dir.exists() {
                let meta = fs::symlink_metadata(&dir).map_err(io(&dir))?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(StoreError::Unsafe(
                        dir.clone(),
                        "expected a private directory, found a link or file".into(),
                    ));
                }
                if let Some(policy) = self.protected
                    && meta.uid() != policy.keyspout_uid
                {
                    return Err(StoreError::Unsafe(
                        dir.clone(),
                        format!(
                            "existing protected directory is owned by UID {}, expected {}",
                            meta.uid(),
                            policy.keyspout_uid
                        ),
                    ));
                }
                let acl_ok = if self.is_public_readable_dir(&dir) {
                    platform::public_read_acl_ok(&dir, true, false)?
                } else {
                    !platform::has_extended_acl(&dir)?
                };
                if meta.mode() & 0o777 != mode || !acl_ok {
                    return Err(StoreError::Unsafe(
                        dir.clone(),
                        format!(
                            "existing protected directory is not {:04o} without unexpected ACLs",
                            mode
                        ),
                    ));
                }
            }
            fs::create_dir_all(&dir).map_err(io(&dir))?;
            fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).map_err(io(&dir))?;
        }
        if self.protected.is_some() {
            for dir in [
                self.root.join("secrets"),
                self.root.join("secrets").join("personal"),
                self.root.join("agents"),
            ] {
                self.apply_public_dir_acl(&dir)?;
            }
            self.validate_protected_tree()?;
        }
        Ok(())
    }

    pub fn is_setup(&self) -> bool {
        self.root.join("vault.json").is_file()
    }

    // ---- vault ----

    pub fn write_vault(&self, file: &VaultFile) -> Result<(), StoreError> {
        write_json_private(&self.root.join("vault.json"), file)
    }

    pub fn read_vault(&self) -> Result<VaultFile, StoreError> {
        let path = self.root.join("vault.json");
        if !path.is_file() {
            return Err(StoreError::NotSetUp(self.root.clone()));
        }
        read_json(&path)
    }

    // ---- agents ----

    pub fn agent_path(&self, name: &str) -> Result<PathBuf, StoreError> {
        if !keyspout_core::agent::valid_name(name) {
            return Err(StoreError::BadName(name.to_string()));
        }
        let agents = self.root.join("agents");
        let legacy = agents.join(format!("{name}.key"));
        if self.protected.is_some() {
            return Ok(legacy);
        }
        let dir = agents.join(name);
        let key = dir.join("recipient.key");
        for component in [&self.root, &agents, &dir] {
            check_agent_component(component, true)?;
        }
        let old = check_agent_component(&legacy, false)?;
        let new = check_agent_component(&key, false)?;
        if old && new {
            return Err(StoreError::Unsafe(key, "conflicting agent keys".into()));
        }
        Ok(if old { legacy } else { key })
    }

    fn ensure_agent_directory(&self, name: &str) -> Result<(), StoreError> {
        if self.protected.is_none() {
            let dir = self.root.join("agents").join(name);
            std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700)
                .create(&dir)
                .or_else(|e| {
                    if e.kind() == std::io::ErrorKind::AlreadyExists {
                        Ok(())
                    } else {
                        Err(e)
                    }
                })
                .map_err(io(&dir))?;
            check_agent_component(&dir, true)?;
        }
        Ok(())
    }

    /// Move one verified legacy identity under the store lock. A rename on
    /// the same filesystem leaves one authoritative file after interruption.
    pub fn migrate_agent(&self, name: &str) -> Result<PathBuf, StoreError> {
        if self.protected.is_some() {
            return Err(StoreError::BadName(name.into()));
        }
        let _lock = self.lock()?;
        let source = self.agent_path(name)?;
        let file = self.read_agent_file(name)?;
        if file.name != name || file.open().is_err() {
            return Err(StoreError::Unsafe(source, "invalid agent identity".into()));
        }
        self.ensure_agent_directory(name)?;
        let dest = self.root.join("agents").join(name).join("recipient.key");
        if source != dest {
            fs::rename(&source, &dest).map_err(io(&source))?;
        }
        Ok(dest)
    }

    pub fn write_agent(&self, file: &AgentKeyFile) -> Result<PathBuf, StoreError> {
        let path = self.agent_path(&file.name)?;
        if path.exists() {
            return Err(StoreError::Io(format!(
                "an agent named '{}' already exists",
                file.name
            )));
        }
        self.ensure_agent_directory(&file.name)?;
        write_json_private(&path, file)?;
        Ok(path)
    }

    pub fn read_agent_file(&self, name: &str) -> Result<AgentKeyFile, StoreError> {
        let path = self.agent_path(name)?;
        if !path.is_file() {
            return Err(StoreError::NoAgent(name.to_string()));
        }
        read_json(&path)
    }

    pub fn list_agents(&self) -> Result<Vec<AgentInfo>, StoreError> {
        let dir = self.root.join("agents");
        if self.protected.is_none() {
            check_agent_component(&self.root, true)?;
            check_agent_component(&dir, true)?;
        }
        let mut out = Vec::new();
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(io(&dir)(e)),
        };
        for entry in entries {
            let entry = entry.map_err(io(&dir))?;
            let path = entry.path();
            let Some(component) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let name = match component.strip_suffix(".key") {
                Some(name) => name,
                None if self.protected.is_none() && keyspout_core::agent::valid_name(component) => {
                    component
                }
                None => continue,
            };
            let file = match self.read_agent_file(name) {
                Ok(file) => file,
                Err(StoreError::NoAgent(_)) => continue,
                Err(error) => return Err(error),
            };
            if file.name != name {
                return Err(StoreError::BadName(name.into()));
            }
            out.push(AgentInfo {
                name: file.name,
                public: file.public,
                created_at: file.created_at,
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub fn remove_agent(&self, name: &str) -> Result<(), StoreError> {
        let path = self.agent_path(name)?;
        if !path.is_file() {
            return Err(StoreError::NoAgent(name.to_string()));
        }
        fs::remove_file(&path).map_err(io(&path))
    }

    // ---- public agent enrollments (public halves only) ----

    fn public_enrollment_path(&self, name: &str) -> Result<PathBuf, StoreError> {
        if !keyspout_core::agent::valid_name(name) {
            return Err(StoreError::BadName(name.to_string()));
        }
        Ok(self.root.join("agents").join(format!("{name}.enroll.json")))
    }

    fn apply_public_dir_acl(&self, path: &Path) -> Result<(), StoreError> {
        if !Path::new(path).exists() {
            return Ok(());
        }
        if platform::public_read_acl_ok(path, true, true)? {
            return Ok(());
        }
        platform::grant_acl("everyone", "read,search", path)?;
        if !platform::public_read_acl_ok(path, true, true)? {
            return Err(StoreError::Unsafe(
                path.to_path_buf(),
                "could not establish the public read ACL".into(),
            ));
        }
        Ok(())
    }

    fn apply_public_file_acl(&self, path: &Path) -> Result<(), StoreError> {
        if platform::public_read_acl_ok(path, false, true)? {
            return Ok(());
        }
        platform::grant_acl("everyone", "read", path)?;
        if !platform::public_read_acl_ok(path, false, true)? {
            return Err(StoreError::Unsafe(
                path.to_path_buf(),
                "could not establish the public read ACL".into(),
            ));
        }
        Ok(())
    }

    pub fn write_agent_enrollment(
        &self,
        enrollment: &AgentEnrollment,
    ) -> Result<PathBuf, StoreError> {
        enrollment
            .validate()
            .map_err(|e| StoreError::Io(format!("invalid agent enrollment: {e}")))?;
        let path = self.public_enrollment_path(&enrollment.name)?;
        let dir = self.root.join("agents");
        fs::create_dir_all(&dir).map_err(io(&dir))?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(io(&dir))?;
        let bytes = serde_json::to_vec_pretty(enrollment)
            .map_err(|e| StoreError::Io(format!("{}: {e}", path.display())))?;
        write_private(&path, &bytes)?;
        self.apply_public_dir_acl(&dir)?;
        self.apply_public_file_acl(&path)?;
        Ok(path)
    }

    pub fn read_agent_enrollment(&self, name: &str) -> Result<Option<AgentEnrollment>, StoreError> {
        let path = self.public_enrollment_path(name)?;
        if !path.exists() {
            return Ok(None);
        }
        let meta = fs::symlink_metadata(&path).map_err(io(&path))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(StoreError::Unsafe(
                path.clone(),
                "the agent enrollment is not a regular file".into(),
            ));
        }
        if let Some(policy) = self.protected
            && (meta.uid() != policy.keyspout_uid
                || meta.mode() & 0o777 != 0o600
                || !platform::public_read_acl_ok(&path, false, true)?)
        {
            return Err(StoreError::Unsafe(
                path.clone(),
                "the agent enrollment has unexpected ownership, mode or ACL".into(),
            ));
        }
        let enrollment: AgentEnrollment = read_json(&path)?;
        enrollment
            .validate()
            .map_err(|e| StoreError::Corrupt(path, e.to_string()))?;
        Ok(Some(enrollment))
    }

    pub fn list_agent_enrollments(&self) -> Result<Vec<AgentEnrollment>, StoreError> {
        let dir = self.root.join("agents");
        let mut out = Vec::new();
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(io(&dir)(e)),
        };
        for entry in entries {
            let entry = entry.map_err(io(&dir))?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(stem) = name.strip_suffix(".enroll.json") else {
                continue;
            };
            if let Some(enrollment) = self.read_agent_enrollment(stem)? {
                out.push(enrollment);
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub fn remove_agent_enrollment(&self, name: &str) -> Result<(), StoreError> {
        let path = self.public_enrollment_path(name)?;
        if !path.is_file() {
            return Err(StoreError::NoAgent(name.to_string()));
        }
        fs::remove_file(&path).map_err(io(&path))
    }

    /// Re-establish the public read/traverse ACLs on the approved public
    /// metadata paths after a restore or staged copy wrote raw files. Every
    /// Record directory and file keeps its private mode and no ACL.
    pub fn apply_public_metadata_acls(&self) -> Result<(), StoreError> {
        if self.protected.is_none() {
            return Ok(());
        }
        for dir in [
            self.root.join("secrets"),
            self.root.join("secrets").join("personal"),
            self.root.join("agents"),
        ] {
            if dir.exists() {
                self.apply_public_dir_acl(&dir)?;
            }
        }
        if let Ok(entries) = fs::read_dir(self.root.join("secrets")) {
            for entry in entries.flatten() {
                let path = entry.path();
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if name.starts_with("names-") && name.ends_with(".json") && path.is_file() {
                    self.apply_public_file_acl(&path)?;
                }
            }
        }
        if let Ok(entries) = fs::read_dir(self.root.join("agents")) {
            for entry in entries.flatten() {
                let path = entry.path();
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if name.ends_with(".enroll.json") && path.is_file() {
                    self.apply_public_file_acl(&path)?;
                }
            }
        }
        Ok(())
    }

    // ---- secrets ----

    pub fn scope_dir(&self, scope: &str) -> PathBuf {
        self.root.join("secrets").join(scope)
    }

    /// Location of the sealed name index for one scope.
    pub fn names_path(&self, scope: &str) -> PathBuf {
        self.root
            .join("secrets")
            .join(format!("names-{scope}.sealed"))
    }

    pub fn write_names(
        &self,
        scope: &str,
        sealed: &keyspout_core::crypto::Sealed,
    ) -> Result<(), StoreError> {
        write_json_private(&self.names_path(scope), sealed)
    }

    pub fn read_names(
        &self,
        scope: &str,
    ) -> Result<Option<keyspout_core::crypto::Sealed>, StoreError> {
        let path = self.names_path(scope);
        if !path.is_file() {
            return Ok(None);
        }
        Ok(Some(read_json(&path)?))
    }

    /// The plaintext name-to-record-id index path in the Protected store.
    pub fn plain_names_path(&self, scope: &str) -> Result<PathBuf, StoreError> {
        if scope.is_empty()
            || !scope
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(StoreError::BadName(scope.to_string()));
        }
        Ok(self
            .root
            .join("secrets")
            .join(format!("names-{scope}.json")))
    }

    /// Write the approved plaintext Name Index and grant local accounts read
    /// and traverse access to the index and its parent directories. Record
    /// directories and files keep their private modes and no ACLs.
    pub fn write_plain_names(
        &self,
        scope: &str,
        map: &std::collections::BTreeMap<String, String>,
    ) -> Result<(), StoreError> {
        let bytes = encode_plain_names(map)
            .map_err(|e| StoreError::Io(format!("invalid plaintext name index: {e}")))?;
        let path = self.plain_names_path(scope)?;
        let secrets = self.root.join("secrets");
        let scope_dir = self.scope_dir(scope);
        for dir in [&secrets, &scope_dir] {
            fs::create_dir_all(dir).map_err(io(dir))?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(io(dir))?;
        }
        write_private(&path, &bytes)?;
        self.apply_public_dir_acl(&secrets)?;
        self.apply_public_dir_acl(&scope_dir)?;
        self.apply_public_file_acl(&path)?;
        Ok(())
    }

    pub fn read_plain_names(
        &self,
        scope: &str,
    ) -> Result<Option<std::collections::BTreeMap<String, String>>, StoreError> {
        let path = self.plain_names_path(scope)?;
        if !path.exists() {
            return Ok(None);
        }
        let meta = fs::symlink_metadata(&path).map_err(io(&path))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(StoreError::Unsafe(
                path.clone(),
                "the plaintext name index is not a regular file".into(),
            ));
        }
        if let Some(policy) = self.protected
            && (meta.uid() != policy.keyspout_uid
                || meta.mode() & 0o777 != 0o600
                || !platform::public_read_acl_ok(&path, false, true)?)
        {
            return Err(StoreError::Unsafe(
                path.clone(),
                "the plaintext name index has unexpected ownership, mode or ACL".into(),
            ));
        }
        let bytes = fs::read(&path).map_err(io(&path))?;
        let map =
            decode_plain_names(&bytes).map_err(|e| StoreError::Corrupt(path, e.to_string()))?;
        Ok(Some(map))
    }

    fn is_public_readable_dir(&self, path: &Path) -> bool {
        if self.protected.is_none() {
            return false;
        }
        let Ok(rel) = path.strip_prefix(&self.root) else {
            return false;
        };
        let comps: Vec<&str> = rel
            .components()
            .filter_map(|c| c.as_os_str().to_str())
            .collect();
        match comps.as_slice() {
            ["secrets"] => true,
            ["secrets", scope] => !scope.is_empty(),
            ["agents"] => true,
            _ => false,
        }
    }

    fn is_public_readable_file(&self, path: &Path) -> bool {
        if self.protected.is_none() {
            return false;
        }
        let Ok(rel) = path.strip_prefix(&self.root) else {
            return false;
        };
        let comps: Vec<&str> = rel
            .components()
            .filter_map(|c| c.as_os_str().to_str())
            .collect();
        match comps.as_slice() {
            ["secrets", file] => file
                .strip_prefix("names-")
                .and_then(|s| s.strip_suffix(".json"))
                .is_some_and(|scope| !scope.is_empty()),
            ["agents", file] => file.ends_with(".enroll.json"),
            _ => false,
        }
    }

    pub fn record_dir(&self, scope: &str, id: &str) -> Result<PathBuf, StoreError> {
        if !valid_id(id) {
            return Err(StoreError::BadName(id.to_string()));
        }
        Ok(self.scope_dir(scope).join(id))
    }

    /// Write a new version and return the version number it got.
    pub fn write_version(
        &self,
        scope: &str,
        id: &str,
        record: &RecordFile,
    ) -> Result<u32, StoreError> {
        let dir = self.record_dir(scope, id)?;
        fs::create_dir_all(&dir).map_err(io(&dir))?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(io(&dir))?;
        let path = dir.join(format!("{:08}.rec", record.version));
        write_json_private(&path, record)?;
        Ok(record.version)
    }

    /// Versions on disk for one secret id, ascending.
    pub fn versions(&self, scope: &str, id: &str) -> Result<Vec<u32>, StoreError> {
        let dir = self.record_dir(scope, id)?;
        let mut out = Vec::new();
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(io(&dir)(e)),
        };
        for entry in entries {
            let entry = entry.map_err(io(&dir))?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("rec") {
                continue;
            }
            if let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                && let Ok(v) = stem.parse::<u32>()
            {
                out.push(v);
            }
        }
        out.sort_unstable();
        Ok(out)
    }

    /// The next version number for a secret id: one more than the highest.
    pub fn next_version(&self, scope: &str, id: &str) -> Result<u32, StoreError> {
        Ok(self.versions(scope, id)?.into_iter().max().unwrap_or(0) + 1)
    }

    pub fn read_version(
        &self,
        scope: &str,
        id: &str,
        version: u32,
    ) -> Result<RecordFile, StoreError> {
        let path = self
            .record_dir(scope, id)?
            .join(format!("{version:08}.rec"));
        if !path.is_file() {
            return Err(StoreError::NoSecret(id.to_string()));
        }
        read_json(&path)
    }

    pub fn read_latest(&self, scope: &str, id: &str) -> Result<RecordFile, StoreError> {
        let latest = self
            .versions(scope, id)?
            .into_iter()
            .max()
            .ok_or_else(|| StoreError::NoSecret(id.to_string()))?;
        self.read_version(scope, id, latest)
    }

    /// Remove every version stored under one opaque id.
    pub fn remove_records(&self, scope: &str, id: &str) -> Result<u32, StoreError> {
        let dir = self.record_dir(scope, id)?;
        let versions = self.versions(scope, id)?;
        if versions.is_empty() {
            return Err(StoreError::NoSecret(id.to_string()));
        }
        let count = versions.len() as u32;
        fs::remove_dir_all(&dir).map_err(io(&dir))?;
        Ok(count)
    }

    // ---- import ledger ----

    fn ledger_path(&self) -> PathBuf {
        self.root.join("imports").join("ledger.json")
    }

    fn read_ledger(&self) -> Result<serde_json::Map<String, serde_json::Value>, StoreError> {
        let path = self.ledger_path();
        if !path.is_file() {
            return Ok(serde_json::Map::new());
        }
        let text = fs::read_to_string(&path).map_err(io(&path))?;
        serde_json::from_str(&text).map_err(|e| StoreError::Corrupt(path, e.to_string()))
    }

    pub fn set_source(&self, scope: &str, id: &str, source: &str) -> Result<(), StoreError> {
        let mut map = self.read_ledger()?;
        let key = format!("{scope}/{id}");
        map.insert(key, serde_json::Value::String(source.to_string()));
        let path = self.ledger_path();
        write_json_private(&path, &serde_json::Value::Object(map))
    }

    pub fn remove_source(&self, scope: &str, id: &str) -> Result<(), StoreError> {
        let mut map = self.read_ledger()?;
        map.remove(&format!("{scope}/{id}"));
        write_json_private(&self.ledger_path(), &serde_json::Value::Object(map))
    }

    pub fn source_of(&self, scope: &str, id: &str) -> Result<Option<String>, StoreError> {
        Ok(self
            .read_ledger()?
            .get(&format!("{scope}/{id}"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()))
    }

    // ---- sweeper ----

    fn schedule_path(&self) -> PathBuf {
        self.root.join("sweeper").join("schedule.json")
    }

    fn proof_path(&self) -> PathBuf {
        self.root.join("sweeper").join("proof.json")
    }

    pub fn write_schedule(&self, schedule: &Schedule) -> Result<(), StoreError> {
        write_json_private(&self.schedule_path(), schedule)
    }

    pub fn read_schedule(&self) -> Result<Option<Schedule>, StoreError> {
        let path = self.schedule_path();
        if !path.is_file() {
            return Ok(None);
        }
        Ok(Some(read_json(&path)?))
    }

    pub fn write_proof(&self, proof: &SweepProof) -> Result<(), StoreError> {
        write_json_private(&self.proof_path(), proof)
    }

    pub fn read_proof(&self) -> Result<Option<SweepProof>, StoreError> {
        let path = self.proof_path();
        if !path.is_file() {
            return Ok(None);
        }
        Ok(Some(read_json(&path)?))
    }

    /// Remove the admission proof before a sweep begins. An interrupted or
    /// incomplete sweep must not leave an older proof admitting shares.
    pub fn clear_proof(&self) -> Result<(), StoreError> {
        let path = self.proof_path();
        match fs::remove_file(&path) {
            Ok(()) => {
                let dir = path.parent().unwrap_or(&self.root);
                if let Ok(dir) = fs::File::open(dir) {
                    let _ = dir.sync_all();
                }
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io(&path)(e)),
        }
    }

    /// The admission rule: a proof must exist, match the armed schedule, not
    /// be from the future, and be younger than twice the declared interval.
    /// At `2 * interval - 1` it is admitted; at `2 * interval` and beyond it
    /// is refused. Returns the interval when admitted.
    pub fn admitted_interval(&self, now: u64) -> Result<u64, StoreError> {
        let schedule = self
            .read_schedule()?
            .ok_or_else(|| StoreError::Io("no sweep schedule is armed; run `ksp setup`".into()))?;
        if schedule.interval_secs == 0 {
            return Err(StoreError::Io("the sweep schedule interval is zero".into()));
        }
        let proof = self.read_proof()?.ok_or_else(|| {
            StoreError::Io("the sweep has not run once yet; run `ksp sweep` before sharing".into())
        })?;
        if proof.interval_secs != schedule.interval_secs {
            return Err(StoreError::Io(
                "the sweep proof interval does not match the armed schedule; run `ksp sweep` again"
                    .into(),
            ));
        }
        if proof.ran_at > now {
            return Err(StoreError::Io(
                "the sweep proof time is in the future; check the clock and run `ksp sweep` again"
                    .into(),
            ));
        }
        let limit = schedule.interval_secs.saturating_mul(2);
        if now - proof.ran_at >= limit {
            return Err(StoreError::Io(
                "the sweep proof is too old; run `ksp sweep` before sharing".into(),
            ));
        }
        Ok(schedule.interval_secs)
    }

    // ---- shares ----

    pub fn shares_dir(&self) -> PathBuf {
        self.root.join("shares")
    }
}

/// A secret name: letters, digits, '_', '-' and '.', up to 128 characters.
pub fn valid_secret_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

/// An opaque record directory id: 32 lowercase hex characters.
pub fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

/// Write a file at 0600 through a unique temporary sibling, sync it and its
/// directory, then rename it into place. A crash leaves either the old file
/// intact or the complete new one, never an acknowledged truncated update.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let counter = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.tmp.{}.{}", std::process::id(), counter));
    let result = (|| -> Result<(), StoreError> {
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)
                .map_err(io(&tmp))?;
            // The mode passed to open(2) is masked by umask. fchmod on the
            // open descriptor sets the private mode without a path race.
            f.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(io(&tmp))?;
            let meta = f.metadata().map_err(io(&tmp))?;
            if !meta.is_file() || meta.mode() & 0o777 != 0o600 {
                return Err(StoreError::Unsafe(
                    tmp.clone(),
                    "temporary write is not a private regular file".into(),
                ));
            }
            f.write_all(bytes).map_err(io(&tmp))?;
            f.sync_all().map_err(io(&tmp))?;
        }
        fs::rename(&tmp, path).map_err(io(path))?;
        let dir = fs::File::open(parent).map_err(io(parent))?;
        dir.sync_all().map_err(io(parent))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn write_json_private<T: Serialize>(path: &Path, value: &T) -> Result<(), StoreError> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| StoreError::Io(format!("{}: {e}", path.display())))?;
    write_private(path, &bytes)
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, StoreError> {
    let text = fs::read_to_string(path).map_err(io(path))?;
    serde_json::from_str(&text).map_err(|e| StoreError::Corrupt(path.to_path_buf(), e.to_string()))
}

/// Refuse foreign owners or links before following a Personal agent path.
/// Missing components are normal during first setup.
fn check_agent_component(path: &Path, directory: bool) -> Result<bool, StoreError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(io(path)(error)),
    };
    // SAFETY: geteuid takes no pointers and returns the effective user ID.
    if meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o022 != 0
        || (if directory {
            !meta.is_dir()
        } else {
            !meta.is_file() || meta.mode() & 0o077 != 0
        })
    {
        return Err(StoreError::Unsafe(
            path.to_owned(),
            "unsafe agent path".into(),
        ));
    }
    Ok(true)
}
