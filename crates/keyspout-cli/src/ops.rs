//! Shared helpers for the commands: where the store is, how to ask for the
//! password, and how to turn a store error into a sentence.

use std::io::IsTerminal;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use keyspout_core::agent::AgentError;
use keyspout_core::vault::{Vault, VaultError};
use keyspout_store::{Store, StoreError};
use thiserror::Error;

/// Anything a command can fail with.
#[derive(Debug, Error)]
pub enum KspError {
    #[error("{0}")]
    Store(#[from] StoreError),
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error("{0}")]
    Agent(#[from] AgentError),
    #[error("{0}")]
    Usage(String),
    #[error("{0}")]
    Io(String),
    #[error("the token or record is not valid: {0}")]
    Format(String),
}

/// Resolve the Personal store root: `KSP_HOME`, else `$HOME/.keyspout`.
///
/// Protected mode never calls this path resolver. Its store root comes from
/// the `keyspout` OS account record and the verified Protected discovery
/// marker, so a caller-controlled `HOME` or `KSP_HOME` cannot redirect it.
pub fn personal_home() -> Result<PathBuf, KspError> {
    if let Some(h) = std::env::var_os("KSP_HOME") {
        return Ok(PathBuf::from(h));
    }
    let home = std::env::var_os("HOME")
        .ok_or_else(|| KspError::Usage("HOME is not set; set KSP_HOME or HOME".into()))?;
    Ok(PathBuf::from(home).join(".keyspout"))
}

/// Compatibility helper for Personal mode call sites.
pub fn home() -> Result<PathBuf, KspError> {
    personal_home()
}

/// Open the Personal store. Protected-mode commands route through
/// `crate::protected` before reaching this helper.
pub fn store() -> Result<Store, KspError> {
    Ok(Store::at(home()?))
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Read the vault password: the UI channel when the account-local UI service
/// spawned this process, else `KSP_PASSPHRASE`, else a hidden prompt.
///
/// The environment variable exists so a script or a test can pass the password
/// without a terminal. It is never put in argv and never printed.
pub fn password() -> Result<zeroize::Zeroizing<String>, KspError> {
    if let Some(p) = crate::password_channel::take_ui_password() {
        return Ok(p);
    }
    if let Ok(p) = std::env::var("KSP_PASSPHRASE") {
        return Ok(zeroize::Zeroizing::new(p));
    }
    if !std::io::stdin().is_terminal() {
        return Err(KspError::Usage(
            "no terminal to ask for the vault password; set KSP_PASSPHRASE or run in a terminal"
                .into(),
        ));
    }
    rpassword::prompt_password("Vault password: ")
        .map(zeroize::Zeroizing::new)
        .map_err(|e| KspError::Io(format!("could not read the password: {e}")))
}

/// Read the vault password when one is available without blocking: from the
/// UI channel, `KSP_PASSPHRASE`, or a terminal prompt. Returns None for a
/// non-interactive caller with no password, which some read-only reports
/// accept.
pub fn optional_password() -> Result<Option<zeroize::Zeroizing<String>>, KspError> {
    if let Some(p) = crate::password_channel::take_ui_password() {
        return Ok(Some(p));
    }
    if let Ok(p) = std::env::var("KSP_PASSPHRASE") {
        return Ok(Some(zeroize::Zeroizing::new(p)));
    }
    if !std::io::stdin().is_terminal() {
        return Ok(None);
    }
    rpassword::prompt_password("Vault password: ")
        .map(|p| Some(zeroize::Zeroizing::new(p)))
        .map_err(|e| KspError::Io(format!("could not read the password: {e}")))
}

/// Ask twice when setting a new password, so a typo is caught.
pub fn new_password() -> Result<zeroize::Zeroizing<String>, KspError> {
    if let Some(p) = crate::password_channel::take_ui_password() {
        return Ok(p);
    }
    if let Ok(p) = std::env::var("KSP_PASSPHRASE") {
        return Ok(zeroize::Zeroizing::new(p));
    }
    if !std::io::stdin().is_terminal() {
        return Err(KspError::Usage(
            "no terminal to ask for the vault password; set KSP_PASSPHRASE or run in a terminal"
                .into(),
        ));
    }
    let first = rpassword::prompt_password("Vault password: ")
        .map_err(|e| KspError::Io(format!("could not read the password: {e}")))?;
    let second = rpassword::prompt_password("Again: ")
        .map_err(|e| KspError::Io(format!("could not read the password: {e}")))?;
    if first != second {
        return Err(KspError::Usage("the passwords do not match".into()));
    }
    Ok(zeroize::Zeroizing::new(first))
}

/// Unlock the store's vault with the password.
pub fn unlock(store: &Store, password: &str) -> Result<Vault, KspError> {
    let file = store.read_vault()?;
    Vault::open(&file, password).map_err(KspError::from)
}

/// Refuse a `--team` on commands the first release does not support.
pub fn refuse_team(team: &Option<String>) -> Result<(), KspError> {
    if team.is_some() {
        return Err(KspError::Usage(
            "teams are not in this release: the team trust design (D6) is still open; \
             secrets live in your own vault for now"
                .into(),
        ));
    }
    Ok(())
}

/// Print a JSON document and return 0.
pub fn emit(json: bool, value: serde_json::Value) -> i32 {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&value).unwrap_or_default()
        );
    }
    0
}
