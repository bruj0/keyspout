//! Per-installation settings under `$KSP_HOME`.
//!
//! The configuration remembers values a user would otherwise pass as
//! environment variables or flags on every command:
//! `operator_user` replaces `KSP_OPERATOR_USER`, and `agent`, `interval_secs`,
//! `no_scheduler` and `installed_bin` are the install choices. `ui_cache_minutes`
//! remembers the Protected Keyspout UI password-cache lifetime preference
//! (`0` disables caching; absent means the 15-minute default). It never holds
//! a vault password, `KSP_PASSPHRASE`, `BW_SESSION`, private agent key or
//! issued token.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use keyspout_core::protected::Mode;
use serde::{Deserialize, Serialize};

use crate::ops::{KspError, now};

/// File name of the per-installation configuration under the store root.
pub const CONFIG_FILE: &str = "config.json";

/// The only configuration shape this release reads or writes.
pub const CONFIG_VERSION: u32 = 1;

/// The remembered install settings. Every field except `version` is optional
/// so an older or hand-edited file can omit a value without failing the
/// command that needs another field.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Config {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_scheduler: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_bin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_cache_minutes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<u64>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: CONFIG_VERSION,
            mode: None,
            role: None,
            operator_user: None,
            agent: None,
            interval_secs: None,
            no_scheduler: None,
            installed_bin: None,
            ui_cache_minutes: None,
            updated_at: None,
        }
    }
}

/// The configuration path for a store root: `$KSP_HOME/config.json`.
pub fn config_path(root: &Path) -> PathBuf {
    root.join(CONFIG_FILE)
}

/// Read the configuration from a store root. A missing file returns `None`;
/// a symlink, non-file, invalid JSON or unknown version is refused with the
/// path so the user can fix it.
pub fn load(root: &Path) -> Result<Option<Config>, KspError> {
    let path = config_path(root);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(KspError::Io(format!("{}: {e}", path.display()))),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(KspError::Usage(format!(
            "the Keyspout configuration {} is not a regular file",
            path.display()
        )));
    }
    let text =
        fs::read_to_string(&path).map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
    let config: Config = serde_json::from_str(&text).map_err(|e| {
        KspError::Format(format!(
            "the Keyspout configuration {} is not valid: {e}",
            path.display()
        ))
    })?;
    if config.version != CONFIG_VERSION {
        return Err(KspError::Usage(format!(
            "the Keyspout configuration {} has unsupported version {}; remove it or run `ksp install` to rewrite it",
            path.display(),
            config.version
        )));
    }
    Ok(Some(config))
}

/// Create the store root with the `0711` mode every mode uses when the config
/// is written before setup. An existing root is used as it is; setup validates
/// its mode and ownership.
fn ensure_root(root: &Path) -> Result<(), KspError> {
    match fs::symlink_metadata(root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(KspError::Usage(format!(
                    "the Keyspout store root {} is not a directory",
                    root.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(root)
                .map_err(|e| KspError::Io(format!("{}: {e}", root.display())))?;
            fs::set_permissions(root, fs::Permissions::from_mode(0o711))
                .map_err(|e| KspError::Io(format!("{}: {e}", root.display())))
        }
        Err(e) => Err(KspError::Io(format!("{}: {e}", root.display()))),
    }
}

/// Write the configuration with mode `0600` and atomic replacement.
pub fn save(root: &Path, config: &Config) -> Result<(), KspError> {
    ensure_root(root)?;
    let bytes = serde_json::to_vec_pretty(config).map_err(|e| KspError::Format(e.to_string()))?;
    keyspout_store::write_private(&config_path(root), &bytes)?;
    Ok(())
}

/// Read the configuration (or a default with the current version), apply one
/// change, stamp `updated_at`, and write it atomically.
pub fn update<F>(root: &Path, change: F) -> Result<Config, KspError>
where
    F: FnOnce(&mut Config),
{
    let mut config = load(root)?.unwrap_or_default();
    config.version = CONFIG_VERSION;
    change(&mut config);
    config.updated_at = Some(now());
    save(root, &config)?;
    Ok(config)
}

/// The configured Operator account name, when one was saved.
pub fn operator_user(root: &Path) -> Result<Option<String>, KspError> {
    Ok(load(root)?
        .and_then(|config| config.operator_user)
        .filter(|name| !name.is_empty()))
}

/// The name of the OS account running this process.
///
/// `USER` is the direct source; when it is unset the home directory's final
/// component is used, which matches `/Users/<name>` on macOS.
pub fn current_user_name() -> Option<String> {
    if let Ok(user) = std::env::var("USER")
        && !user.is_empty()
    {
        return Some(user);
    }
    std::env::var_os("HOME")
        .and_then(|home| {
            PathBuf::from(home)
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
        })
        .filter(|name| !name.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn temp_root(label: &str) -> PathBuf {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ksp-config-test-{}-{label}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        path
    }

    #[test]
    fn save_creates_a_0711_root_and_a_0600_config_that_round_trips() {
        let root = temp_root("roundtrip");
        let config = Config {
            mode: Some(Mode::Protected),
            role: Some("keyspout".into()),
            operator_user: Some("myuser".into()),
            agent: Some("build".into()),
            interval_secs: Some(120),
            no_scheduler: Some(true),
            installed_bin: Some("/usr/local/bin/ksp".into()),
            ..Config::default()
        };
        save(&root, &config).unwrap();

        let root_meta = fs::symlink_metadata(&root).unwrap();
        assert_eq!(root_meta.mode() & 0o777, 0o711);
        let file_meta = fs::symlink_metadata(config_path(&root)).unwrap();
        assert_eq!(file_meta.mode() & 0o777, 0o600);

        let loaded = load(&root).unwrap().expect("config exists");
        assert_eq!(loaded.mode, Some(Mode::Protected));
        assert_eq!(loaded.operator_user.as_deref(), Some("myuser"));
        assert_eq!(loaded.agent.as_deref(), Some("build"));
        assert_eq!(loaded.interval_secs, Some(120));
        assert_eq!(loaded.no_scheduler, Some(true));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_missing_config_is_none_and_an_unknown_version_is_refused() {
        let root = temp_root("version");
        assert_eq!(load(&root).unwrap(), None);
        fs::create_dir_all(&root).unwrap();
        fs::write(
            config_path(&root),
            r#"{"version":99,"operator_user":"myuser"}"#,
        )
        .unwrap();
        let err = load(&root).unwrap_err().to_string();
        assert!(err.contains("unsupported version 99"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn update_preserves_other_fields_and_stamps_the_time() {
        let root = temp_root("update");
        update(&root, |config| {
            config.operator_user = Some("myuser".into());
            config.agent = Some("cursor".into());
        })
        .unwrap();
        let updated = update(&root, |config| {
            config.installed_bin = Some("/tmp/ksp".into());
        })
        .unwrap();
        assert_eq!(updated.operator_user.as_deref(), Some("myuser"));
        assert_eq!(updated.agent.as_deref(), Some("cursor"));
        assert_eq!(updated.installed_bin.as_deref(), Some("/tmp/ksp"));
        assert!(updated.updated_at.is_some());
        assert_eq!(operator_user(&root).unwrap().as_deref(), Some("myuser"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_symlink_config_is_refused() {
        let root = temp_root("symlink");
        fs::create_dir_all(&root).unwrap();
        let target = temp_root("target");
        fs::write(&target, b"{}").unwrap();
        std::os::unix::fs::symlink(&target, config_path(&root)).unwrap();
        let err = load(&root).unwrap_err().to_string();
        assert!(err.contains("not a regular file"), "{err}");
        let _ = fs::remove_file(&target);
        let _ = fs::remove_dir_all(&root);
    }
}
