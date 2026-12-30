//! The build-selected platform implementation. Only this file names the
//! target-specific commands and job locations.

use std::path::{Path, PathBuf};

use super::{Account, Platform};
use crate::ops::KspError;

#[cfg(target_os = "macos")]
mod selected {
    use super::super::RecoveryPicker;
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};

    fn plist_label(path: &Path) -> Option<String> {
        let text = fs::read_to_string(path).ok()?;
        let after = text.split_once("<key>Label</key>")?.1;
        let value = after
            .split_once("<string>")?
            .1
            .split_once("</string>")?
            .0
            .trim();
        if value.is_empty() || value.contains('/') {
            return None;
        }
        Some(value.to_string())
    }

    pub struct MacPlatform;

    static MAC: MacPlatform = MacPlatform;

    pub fn platform() -> &'static dyn Platform {
        &MAC
    }

    impl Platform for MacPlatform {
        fn lookup_account(&self, name: &str) -> Result<Account, KspError> {
            if name.is_empty() || name.contains('/') || name.contains('\0') {
                return Err(KspError::Usage(format!(
                    "'{name}' is not a valid account name"
                )));
            }
            let out = Command::new("/usr/bin/dscl")
                .args([
                    ".",
                    "-read",
                    &format!("/Users/{name}"),
                    "UniqueID",
                    "PrimaryGroupID",
                    "NFSHomeDirectory",
                ])
                .output()
                .map_err(|e| {
                    KspError::Io(format!("could not read the account record for {name}: {e}"))
                })?;
            if !out.status.success() {
                return Err(KspError::Usage(format!(
                    "the OS account '{name}' does not exist; create it before enabling Protected mode"
                )));
            }
            let text = String::from_utf8_lossy(&out.stdout);
            let mut uid = None;
            let mut gid = None;
            let mut home = None;
            for line in text.lines() {
                if let Some((key, value)) = line.split_once(':') {
                    let value = value.trim();
                    match key.trim() {
                        "UniqueID" => uid = value.parse::<u32>().ok(),
                        "PrimaryGroupID" => gid = value.parse::<u32>().ok(),
                        "NFSHomeDirectory" => home = Some(PathBuf::from(value)),
                        _ => {}
                    }
                }
            }
            let uid =
                uid.ok_or_else(|| KspError::Usage(format!("account {name} has no numeric UID")))?;
            let gid =
                gid.ok_or_else(|| KspError::Usage(format!("account {name} has no numeric GID")))?;
            let home =
                home.ok_or_else(|| KspError::Usage(format!("account {name} has no home record")))?;
            let groups = Command::new("/usr/bin/id")
                .args(["-Gn", name])
                .output()
                .map_err(|e| KspError::Io(format!("could not read groups for {name}: {e}")))?;
            let is_admin = String::from_utf8_lossy(&groups.stdout)
                .split_whitespace()
                .any(|g| g == "admin");
            Ok(Account {
                name: name.to_string(),
                uid,
                gid,
                home,
                is_admin,
            })
        }

        fn lookup_account_by_uid(&self, uid: u32) -> Result<Account, KspError> {
            let out = Command::new("/usr/bin/dscl")
                .args([".", "-list", "/Users", "UniqueID"])
                .output()
                .map_err(|e| KspError::Io(format!("could not list OS accounts: {e}")))?;
            if !out.status.success() {
                return Err(KspError::Io("could not list OS accounts with dscl".into()));
            }
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let mut fields = line.split_whitespace();
                let Some(name) = fields.next() else { continue };
                let Some(id) = fields.next().and_then(|v| v.parse::<u32>().ok()) else {
                    continue;
                };
                if id == uid {
                    return self.lookup_account(name);
                }
            }
            Err(KspError::Usage(format!(
                "no OS account has the assigned UID {uid}"
            )))
        }

        fn has_extended_acl(&self, path: &Path) -> Result<bool, KspError> {
            let out = Command::new("/bin/ls")
                .arg("-lde")
                .arg(path)
                .output()
                .map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
            if !out.status.success() {
                if String::from_utf8_lossy(&out.stderr).contains("No such file") {
                    return Ok(false);
                }
                return Err(KspError::Io(format!(
                    "could not inspect permissions on {}",
                    path.display()
                )));
            }
            let text = String::from_utf8_lossy(&out.stdout);
            let mut lines = text.lines();
            // The first line's trailing `+` or `@` differs across macOS
            // releases; parse numbered ACL lines instead.
            lines.next();
            Ok(lines.any(|line| {
                line.split_once(':')
                    .map(|(_, rest)| rest.contains(" allow "))
                    .unwrap_or(false)
            }))
        }

        fn choose_recovery_path(&self, picker: RecoveryPicker) -> Result<Option<String>, KspError> {
            use std::os::unix::fs::MetadataExt;
            // A background account cannot display a dialog on another user's desktop.
            if fs::metadata("/dev/console").map(|m| m.uid()).ok()
                != Some(crate::protected::current_uid())
            {
                return Err(KspError::Io("No active desktop".into()));
            }
            // Only fixed scripts run here. Never interpolate a path or browser input.
            let choice = match picker {
                RecoveryPicker::Archive => r#"choose file with prompt "Choose a Keyspout backup""#,
                RecoveryPicker::Folder => {
                    r#"choose folder with prompt "Choose a folder for Keyspout" with invisibles"#
                }
                RecoveryPicker::Backup => {
                    r#"choose file name with prompt "Choose a new backup file" default name "keyspout-backup.kspbak""#
                }
            };
            let script = format!(
                "try\nreturn POSIX path of ({choice})\non error number -128\nreturn \"\"\nend try"
            );
            let output = Command::new("/usr/bin/osascript")
                .env_clear()
                .args(["-e", &script])
                .output()
                .map_err(|e| KspError::Io(e.to_string()))?;
            if !output.status.success() {
                return Err(KspError::Io("Could not open the picker".into()));
            }
            let path = String::from_utf8(output.stdout).map_err(|e| KspError::Io(e.to_string()))?;
            let path = path.strip_suffix('\n').unwrap_or(&path);
            match path {
                "" => Ok(None),
                p if p.starts_with('/') && p.trim() == p && !p.contains(['\n', '\r']) => {
                    Ok(Some(p.into()))
                }
                _ => Err(KspError::Io("Unsupported path".into())),
            }
        }

        fn open_url(&self, url: &str) -> Result<(), KspError> {
            Command::new("/usr/bin/open")
                .arg(url)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| KspError::Io(format!("could not open the browser: {e}")))?;
            Ok(())
        }

        fn sweep_job_path(&self, home: &Path, protected: bool) -> PathBuf {
            let file = if protected {
                "org.keyspout.protected.sweep.plist"
            } else {
                "org.keyspout.sweep.plist"
            };
            home.join("Library").join("LaunchAgents").join(file)
        }

        fn install_sweep_job(
            &self,
            path: &Path,
            text: &str,
            private: bool,
        ) -> Result<(), KspError> {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| KspError::Io(format!("{}: {e}", parent.display())))?;
            }
            if private {
                keyspout_store::write_private(path, text.as_bytes())
                    .map_err(|e| KspError::Io(e.to_string()))?;
            } else {
                fs::write(path, text)
                    .map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
                fs::set_permissions(path, fs::Permissions::from_mode(0o644))
                    .map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
            }
            Ok(())
        }

        fn load_sweep_job(&self, path: &Path, _home: &Path, uid: u32) -> Result<(), KspError> {
            // A GUI login owns gui/<uid>. Without one (a headless setup or a
            // non-console account) that domain refuses bootstrap with 125, and
            // the per-user domain loads the Background-session job instead.
            let label = plist_label(path);
            let mut failures = Vec::new();
            for domain in [format!("gui/{uid}"), format!("user/{uid}")] {
                // A job with this label may still be loaded from an earlier
                // run; launchd refuses a second copy with EIO, so replace it.
                if let Some(label) = &label {
                    let _ = Command::new("/bin/launchctl")
                        .args(["bootout", &format!("{domain}/{label}")])
                        .output();
                }
                let out = Command::new("/bin/launchctl")
                    .args(["bootstrap", &domain])
                    .arg(path)
                    .output()
                    .map_err(|e| KspError::Io(format!("could not run launchctl: {e}")))?;
                if out.status.success() {
                    return Ok(());
                }
                let message = String::from_utf8_lossy(&out.stderr).trim().to_string();
                failures.push(format!("launchctl bootstrap {domain} failed: {message}"));
            }
            Err(KspError::Io(failures.join("; ")))
        }

        fn remove_sweep_job(&self, path: &Path, _home: &Path, uid: u32) -> Result<(), KspError> {
            let label = plist_label(path);
            for domain in [format!("gui/{uid}"), format!("user/{uid}")] {
                if let Some(label) = &label {
                    let _ = Command::new("/bin/launchctl")
                        .args(["bootout", &format!("{domain}/{label}")])
                        .output();
                }
                let _ = Command::new("/bin/launchctl")
                    .args(["bootout", &domain])
                    .arg(path)
                    .output();
            }
            match fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(KspError::Io(format!("{}: {e}", path.display()))),
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod selected {
    use super::*;

    pub struct UnsupportedPlatform;

    static UNSUPPORTED: UnsupportedPlatform = UnsupportedPlatform;

    pub fn platform() -> &'static dyn Platform {
        &UNSUPPORTED
    }

    fn unsupported() -> KspError {
        KspError::Usage(
            "this Protected operation is supported on macOS only and this platform has no implementation yet"
                .into(),
        )
    }

    impl Platform for UnsupportedPlatform {
        fn lookup_account(&self, _name: &str) -> Result<Account, KspError> {
            Err(unsupported())
        }
        fn lookup_account_by_uid(&self, _uid: u32) -> Result<Account, KspError> {
            Err(unsupported())
        }
        fn has_extended_acl(&self, _path: &Path) -> Result<bool, KspError> {
            Err(unsupported())
        }
        fn open_url(&self, _url: &str) -> Result<(), KspError> {
            Err(unsupported())
        }
        fn sweep_job_path(&self, _home: &Path, _protected: bool) -> PathBuf {
            PathBuf::new()
        }
        fn install_sweep_job(
            &self,
            _path: &Path,
            _text: &str,
            _private: bool,
        ) -> Result<(), KspError> {
            Err(unsupported())
        }
        fn load_sweep_job(&self, _path: &Path, _home: &Path, _uid: u32) -> Result<(), KspError> {
            Err(unsupported())
        }
        fn remove_sweep_job(&self, _path: &Path, _home: &Path, _uid: u32) -> Result<(), KspError> {
            Err(unsupported())
        }
    }
}

pub use selected::platform;

/// Only include a shared destination on systems whose installer provisions it.
pub fn desktop_staging() -> Option<&'static Path> {
    #[cfg(target_os = "macos")]
    return Some(Path::new("/Users/Shared/Keyspout Recovery"));
    #[cfg(not(target_os = "macos"))]
    None
}
