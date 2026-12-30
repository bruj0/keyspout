//! `setup` installs the sweep schedule: a per-user launchd agent that runs
//! `ksp sweep` at the declared interval for the account that owns the store.
//!
//! The job file is configuration, not evidence. The proof a sweep writes is
//! what admits a share. Loading the job is attempted without root; when it
//! cannot be loaded, the written plist stays and setup prints the exact
//! `sudo` command to activate it plus the manual `ksp sweep` fallback.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use keyspout_store::Store;

use crate::ops::KspError;
use crate::platform;
use crate::protected;

/// One installed sweep job and whether launchd accepted it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepJob {
    pub path: PathBuf,
    pub loaded: bool,
    pub load_error: Option<String>,
    pub owner_uid: u32,
}

impl SweepJob {
    /// The exact `sudo` command that loads the plist.
    pub fn fallback_command(&self) -> String {
        format!(
            "sudo launchctl bootstrap gui/{} {}",
            self.owner_uid,
            self.path.display()
        )
    }

    /// The sentence setup prints when the plist is written but not loaded.
    pub fn fallback_sentence(&self) -> String {
        format!(
            "The sweep job at {} could not be loaded without elevation ({}). Load it with `{}`, or run `ksp sweep` manually before sharing.",
            self.path.display(),
            self.load_error
                .clone()
                .unwrap_or_else(|| "load refused".into()),
            self.fallback_command()
        )
    }
}

/// Escapes the five XML characters for a plist text value.
fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// The plist text for a sweep job running `binary sweep` every `interval_secs`.
pub fn plist(binary: &str, interval_secs: u64, log: &str) -> String {
    plist_with(binary, interval_secs, log, "org.keyspout.sweep")
}

/// Build a plist with an explicit label. The job is a user LaunchAgent and
/// carries no `UserName`; launchd runs it as the account that owns it.
pub fn plist_with(binary: &str, interval_secs: u64, log: &str, label: &str) -> String {
    let binary = xml_escape(binary);
    let log = xml_escape(log);
    let label = xml_escape(label);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!--
  Keyspout sweep - configuration, not evidence.
  The signed proof a sweep writes is what admits a share; this job only keeps
  it fresh at the declared interval. Written by `ksp setup`.
-->
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{binary}</string>
    <string>sweep</string>
  </array>
  <key>StartInterval</key>
  <integer>{interval_secs}</integer>
  <key>RunAtLoad</key>
  <true/>
  <key>LimitLoadToSessionType</key>
  <array>
    <string>Aqua</string>
    <string>Background</string>
  </array>
  <key>StandardOutPath</key>
  <string>{log}</string>
  <key>StandardErrorPath</key>
  <string>{log}</string>
</dict>
</plist>
"#
    )
}

fn load_or_report(path: &Path, home: &Path, uid: u32) -> (bool, Option<String>) {
    match platform::current().load_sweep_job(path, home, uid) {
        Ok(()) => (true, None),
        Err(e) => (false, Some(e.to_string())),
    }
}

/// Install the Keyspout app's user LaunchAgent for Protected mode. It never
/// stages a root daemon and never invokes sudo.
pub fn install_protected(
    store: &Store,
    owner_home: &Path,
    binary: &Path,
    interval_secs: u64,
    no_scheduler: bool,
) -> Result<Option<SweepJob>, KspError> {
    if no_scheduler {
        return Ok(None);
    }
    let exe = binary
        .to_str()
        .ok_or_else(|| KspError::Io("the trusted binary path is not UTF-8".into()))?;
    let logs = store.root().join("sweeper");
    fs::create_dir_all(&logs).map_err(|e| KspError::Io(format!("{}: {e}", logs.display())))?;
    fs::set_permissions(&logs, fs::Permissions::from_mode(0o700))
        .map_err(|e| KspError::Io(format!("{}: {e}", logs.display())))?;
    let log = logs.join("protected-sweep.log");
    // launchd creates StandardOutPath with its own ownership and mode if the
    // file is absent, which would break the protected tree's 0600 rule.
    keyspout_store::write_private(&log, b"")?;
    let path = platform::current().sweep_job_path(owner_home, true);
    let text = plist_with(
        exe,
        interval_secs,
        &log.to_string_lossy(),
        "org.keyspout.protected.sweep",
    );
    platform::current().install_sweep_job(&path, &text, true)?;
    let uid = protected::current_uid();
    let (loaded, load_error) = load_or_report(&path, owner_home, uid);
    Ok(Some(SweepJob {
        path,
        loaded,
        load_error,
        owner_uid: uid,
    }))
}

/// Install the sweep job for this personal user.
///
/// Returns `None` when the caller opted out or when the store is not the
/// default `$HOME/.keyspout` location, so tests and throwaway stores never
/// touch the personal user's launchd job directory.
pub fn install(
    store: &Store,
    interval_secs: u64,
    no_scheduler: bool,
    binary: Option<&Path>,
) -> Result<Option<SweepJob>, KspError> {
    if no_scheduler {
        return Ok(None);
    }
    let Some(home) = std::env::var_os("HOME") else {
        return Ok(None);
    };
    let home = PathBuf::from(home);
    if store.root() != home.join(".keyspout") {
        return Ok(None);
    }
    let current = match binary {
        Some(path) => path.to_path_buf(),
        None => std::env::current_exe()
            .map_err(|e| KspError::Io(format!("could not find this binary: {e}")))?,
    };
    let exe = current
        .to_str()
        .ok_or_else(|| KspError::Io("this binary's path is not UTF-8".into()))?;
    let log = store.root().join("sweeper").join("sweep.log");
    let path = platform::current().sweep_job_path(&home, false);
    let text = plist(exe, interval_secs, &log.to_string_lossy());
    // The personal job is regular user configuration, readable by launchd.
    platform::current().install_sweep_job(&path, &text, false)?;
    let uid = protected::current_uid();
    let (loaded, load_error) = load_or_report(&path, &home, uid);
    Ok(Some(SweepJob {
        path,
        loaded,
        load_error,
        owner_uid: uid,
    }))
}

/// Remove the personal or Protected sweep job for an account during reset.
/// Best effort: a missing file is not an error.
pub fn remove(home: &Path, protected_job: bool) -> Result<Option<PathBuf>, KspError> {
    let path = platform::current().sweep_job_path(home, protected_job);
    if !path.is_absolute() {
        return Ok(None);
    }
    let uid = protected::current_uid();
    platform::current().remove_sweep_job(&path, home, uid)?;
    Ok(Some(path))
}

#[cfg(test)]
mod tests {
    use super::plist;

    #[test]
    fn the_plist_names_the_binary_and_interval_and_escapes_paths() {
        let text = plist("/Users/a&b/ksp", 3600, "/tmp/sweep.log");
        assert!(text.contains("<string>/Users/a&amp;b/ksp</string>"));
        assert!(text.contains("<string>sweep</string>"));
        assert!(text.contains("<integer>3600</integer>"));
        assert!(text.contains("<key>RunAtLoad</key>"));
        assert!(text.contains("<string>Background</string>"));
        assert!(text.contains("org.keyspout.sweep"));
        assert!(!text.contains("UserName"));
    }

    #[test]
    fn the_protected_plist_is_a_user_agent_without_a_user_name() {
        let text = super::plist_with(
            "/usr/local/bin/ksp",
            4,
            "/Users/keyspout/.keyspout/sweeper/log",
            "org.keyspout.protected.sweep",
        );
        assert!(!text.contains("<key>UserName</key>"));
        assert!(text.contains("org.keyspout.protected.sweep"));
        assert!(text.contains("<string>sweep</string>"));
        assert!(text.contains("<integer>4</integer>"));
    }

    #[test]
    fn a_load_failure_reports_a_sudo_fallback_and_manual_sweep() {
        let job = super::SweepJob {
            path: std::path::PathBuf::from("/Users/keyspout/sweep-job.plist"),
            loaded: false,
            load_error: Some("launchctl bootstrap failed".into()),
            owner_uid: 502,
        };
        assert_eq!(
            job.fallback_command(),
            "sudo launchctl bootstrap gui/502 /Users/keyspout/sweep-job.plist"
        );
        let sentence = job.fallback_sentence();
        assert!(sentence.contains("sudo launchctl bootstrap gui/502"));
        assert!(sentence.contains("ksp sweep"));
    }
}
