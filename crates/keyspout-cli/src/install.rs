//! `ksp install`: configure the account and create its store.
//!
//! It detects Personal mode, the Protected Keyspout app role or the Protected
//! Operator role, shows the actions it will take and asks for confirmation
//! before changing anything. The binary is the single OS-level `ksp`
//! (`/usr/local/bin/ksp` or Homebrew's default); install never copies it
//! into an account. It writes `$KSP_HOME/config.json` so the Operator account
//! and install choices are remembered, and runs setup when the mode has no
//! vault yet. It never resets an existing vault; `ksp setup --reset` does that.

use std::fs;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use keyspout_core::protected::{Mode, PROTECTED_ACCOUNT};
use keyspout_store::Store;

use crate::ops::{self, KspError};
use crate::protected::{self, Account, Discovery};
use crate::{config, scheduler, setup};

/// Explicit mode choice for `ksp install --mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ModeChoice {
    Personal,
    Protected,
}

/// Arguments from the CLI.
pub struct InstallArgs {
    pub agent: Option<String>,
    pub interval_secs: Option<u64>,
    pub no_scheduler: bool,
    pub scheduler: bool,
    pub operator: Option<String>,
    pub yes: bool,
    pub confirm: Option<String>,
    pub mode: Option<ModeChoice>,
    pub json: bool,
}

/// The role install detected for the current account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detected {
    Personal,
    ProtectedKeyspout,
    ProtectedOperator,
}

/// What a valid Protected binding says about the current account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundRole {
    Keyspout,
    Operator,
    Other,
}

/// Classify the current account from an optional binding, the OS account
/// record and the requested mode. No environment variable is consulted here,
/// so the rules are testable without the host's accounts.
fn classify(
    requested: Option<ModeChoice>,
    bound: Option<BoundRole>,
    keyspout_uid: Option<u32>,
    current_uid: u32,
    test_mode: Option<ModeChoice>,
) -> Result<Detected, KspError> {
    if let Some(role) = bound {
        if requested == Some(ModeChoice::Personal) {
            return Err(KspError::Usage(
                "this machine is bound to Protected mode; `ksp install --mode personal` is refused"
                    .into(),
            ));
        }
        return match role {
            BoundRole::Keyspout => Ok(Detected::ProtectedKeyspout),
            BoundRole::Operator => Ok(Detected::ProtectedOperator),
            BoundRole::Other => Err(KspError::Usage(
                "this account is neither the Keyspout app account nor the Operator account for this Protected store"
                    .into(),
            )),
        };
    }
    let requested = requested.or(test_mode);
    match requested {
        Some(ModeChoice::Personal) => Ok(Detected::Personal),
        Some(ModeChoice::Protected) => match keyspout_uid {
            Some(uid) if uid == current_uid => Ok(Detected::ProtectedKeyspout),
            Some(_) => Err(KspError::Usage(
                "Protected install must run as the Keyspout app (keyspout); sign in as that account and run `ksp install`".into(),
            )),
            None => Err(KspError::Usage(format!(
                "the OS account '{PROTECTED_ACCOUNT}' does not exist; create the Keyspout app account as a Standard account in System Settings, then sign in as it"
            ))),
        },
        None => {
            if keyspout_uid == Some(current_uid) {
                Ok(Detected::ProtectedKeyspout)
            } else {
                Ok(Detected::Personal)
            }
        }
    }
}

fn forced_test_mode() -> Option<ModeChoice> {
    if !protected::test_build() {
        return None;
    }
    match std::env::var(protected::SETUP_MODE_ENV).ok().as_deref() {
        Some("protected") => Some(ModeChoice::Protected),
        Some("personal") => Some(ModeChoice::Personal),
        _ => None,
    }
}

/// Run `ksp install`.
pub fn run(args: InstallArgs) -> Result<i32, KspError> {
    let discovery = protected::discover()?;
    let bound = discovery.as_ref().map(|discovery| {
        if discovery.is_keyspout() {
            BoundRole::Keyspout
        } else if discovery.is_operator() {
            BoundRole::Operator
        } else {
            BoundRole::Other
        }
    });
    let keyspout = protected::lookup_account(PROTECTED_ACCOUNT).ok();
    let detected = classify(
        args.mode,
        bound,
        keyspout.as_ref().map(|account| account.uid),
        protected::current_uid(),
        forced_test_mode(),
    )?;
    if args.scheduler && detected != Detected::ProtectedKeyspout {
        return Err(KspError::Usage(
            "--scheduler requires the Protected Keyspout account".into(),
        ));
    }
    match detected {
        Detected::Personal => {
            if args.mode != Some(ModeChoice::Personal) && operator_config_says_protected() {
                return Err(KspError::Usage(
                    "this account last installed Protected mode as the Operator, but no Protected discovery marker exists; run Protected setup as the Keyspout app (keyspout), or pass `--mode personal` to install a Personal vault"
                        .into(),
                ));
            }
            install_personal(&args, None)
        }
        Detected::ProtectedKeyspout => {
            let owner = keyspout.ok_or_else(|| {
                KspError::Usage(format!(
                    "the OS account '{PROTECTED_ACCOUNT}' does not exist; create the Keyspout app account as a Standard account in System Settings, then sign in as it"
                ))
            })?;
            install_protected_keyspout(&args, discovery, owner)
        }
        Detected::ProtectedOperator => {
            let discovery = discovery.ok_or_else(|| {
                KspError::Usage(
                    "install needs a valid Protected discovery marker for the Operator account"
                        .into(),
                )
            })?;
            install_protected_operator(&args, discovery)
        }
    }
}

fn operator_config_says_protected() -> bool {
    let Ok(root) = ops::personal_home() else {
        return false;
    };
    match config::load(&root) {
        Ok(Some(config)) => {
            config.mode == Some(Mode::Protected) && config.role.as_deref() == Some("operator")
        }
        _ => false,
    }
}

fn home_dir() -> Result<PathBuf, KspError> {
    std::env::var_os("HOME").map(PathBuf::from).ok_or_else(|| {
        KspError::Usage("HOME is not set; run install from a normal login session".into())
    })
}

fn current_operator(home: &Path) -> String {
    config::current_user_name().unwrap_or_else(|| {
        home.file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_else(|| "operator".to_string())
    })
}

/// Resolve the single OS-level binary that is running this command.
///
/// A release build accepts only `/usr/local/bin/ksp` or
/// `/opt/homebrew/bin/ksp` (or a Homebrew symlink resolving into its prefix).
/// A test build accepts the current executable so host tests can drive
/// `ksp install` without writing into `/usr/local/bin`.
pub(crate) fn installed_binary() -> Result<PathBuf, KspError> {
    let current = std::env::current_exe()
        .map_err(|e| KspError::Io(format!("could not find this binary: {e}")))?;
    let canonical = fs::canonicalize(&current).unwrap_or_else(|_| current.clone());
    if protected::test_build() {
        return Ok(current);
    }
    if let Some(matched) = os_binary_match(&current, &canonical) {
        return Ok(matched);
    }
    Err(KspError::Usage(format!(
        "ksp must be the single OS-level binary at {} or {} (Homebrew's default); this is {}; install it there and rerun `ksp install`",
        protected::OS_BINARY_PATHS[0],
        protected::OS_BINARY_PATHS[1],
        current.display()
    )))
}

fn os_binary_match(current: &Path, canonical: &Path) -> Option<PathBuf> {
    for candidate in protected::OS_BINARY_PATHS {
        let path = Path::new(candidate);
        if path == current {
            return Some(path.to_path_buf());
        }
        if fs::canonicalize(path).ok().as_deref() == Some(canonical) {
            return Some(path.to_path_buf());
        }
    }
    None
}

fn binary_line(bin: &Path) -> String {
    format!("Using the OS-level ksp binary at {}", bin.display())
}

/// Show the detected mode and planned actions, then ask the operator to
/// confirm. `--yes` skips the prompt; `--confirm yes` is the explicit typed
/// confirmation a reviewed dialog passes. A non-interactive caller without
/// either is refused instead of changing anything.
fn confirm_install(
    yes: bool,
    confirm: Option<&str>,
    json: bool,
    lines: &[String],
) -> Result<(), KspError> {
    let say = |line: &str| {
        if json {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
    };
    for line in lines {
        say(line);
    }
    if yes {
        return Ok(());
    }
    if let Some(phrase) = confirm {
        if phrase == "yes" {
            return Ok(());
        }
        return Err(KspError::Usage(
            "install was not confirmed; nothing was changed".into(),
        ));
    }
    if !std::io::stdin().is_terminal() {
        return Err(KspError::Usage(
            "install needs confirmation; run it in a terminal, or pass `ksp install --confirm yes` (or `--yes` in a script)"
                .into(),
        ));
    }
    let prompt = "Type yes to install; press Enter to cancel: ";
    if json {
        eprint!("{prompt}");
        std::io::stderr()
            .flush()
            .map_err(|e| KspError::Io(e.to_string()))?;
    } else {
        print!("{prompt}");
        std::io::stdout()
            .flush()
            .map_err(|e| KspError::Io(e.to_string()))?;
    }
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| KspError::Io(e.to_string()))?;
    match line.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => Ok(()),
        _ => Err(KspError::Usage(
            "install was not confirmed; nothing was changed".into(),
        )),
    }
}

fn print_result(document: &serde_json::Value, lines: &[String], json: bool) {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(document).unwrap_or_default()
        );
    } else {
        for line in lines {
            println!("{line}");
        }
    }
}

fn install_config_settings(
    root: &Path,
    args: &InstallArgs,
    existing: Option<&config::Config>,
) -> Result<(String, u64, bool), KspError> {
    let (agent, interval) =
        setup::apply_config_defaults(args.agent.as_deref(), args.interval_secs, root)?;
    let no_scheduler =
        args.no_scheduler || existing.and_then(|cfg| cfg.no_scheduler).unwrap_or(false);
    Ok((agent, interval, no_scheduler))
}

pub(crate) fn install_personal(args: &InstallArgs, backup: Option<&Path>) -> Result<i32, KspError> {
    let root = ops::personal_home()?;
    let home = home_dir()?;
    let operator = current_operator(&home);
    let existing = config::load(&root)?;
    let (agent, interval, no_scheduler) = install_config_settings(&root, args, existing.as_ref())?;
    let store = Store::at(&root);
    let already = store.is_setup();
    let bin = installed_binary()?;
    let config_path = config::config_path(&root);
    let mut summary = vec![
        "Detected mode: Personal".to_string(),
        format!("Account: {operator}"),
        format!("OS-level ksp: {}", bin.display()),
        format!("Write configuration: {}", config_path.display()),
        "Personal mode: this OS account and its Operator Agents share the vault; protection depends on the vault password.".to_string(),
    ];
    if already {
        summary.push(format!(
            "Personal mode is already set up at {}; setup will not run again.",
            root.display()
        ));
    } else {
        summary.push(format!(
            "Run setup: vault at {}, agent '{agent}', sweep every {interval}s{}",
            root.display(),
            if no_scheduler {
                " (no sweep job)"
            } else {
                " with a launchd user job"
            }
        ));
    }
    confirm_install(args.yes, args.confirm.as_deref(), args.json, &summary)?;
    config::update(&root, |cfg| {
        cfg.mode = Some(Mode::Personal);
        cfg.role = Some("operator".to_string());
        cfg.operator_user = Some(operator.clone());
        cfg.agent = Some(agent.clone());
        cfg.interval_secs = Some(interval);
        cfg.no_scheduler = Some(no_scheduler);
        cfg.installed_bin = Some(bin.display().to_string());
    })?;
    let mut lines = vec![
        binary_line(&bin),
        format!("Configuration written at {}", config_path.display()),
    ];
    let document = if already {
        let vault_id = store.read_vault()?.id;
        lines.push(format!(
            "Personal mode is already set up at {}; the vault was not changed.",
            root.display()
        ));
        lines.push("Next: ksp status; then ksp import ./path/to/.env".into());
        serde_json::json!({
            "ok": true,
            "mode": "personal",
            "role": "operator",
            "account": operator,
            "operator_user": operator,
            "home": root,
            "vault_id": vault_id,
            "agent": agent,
            "sweep_interval_secs": interval,
            "installed_bin": bin,
            "config": config_path,
            "already_set_up": true,
            "setup_ran": false,
            "next": "ksp status; then ksp import ./path/to/.env",
        })
    } else {
        let outcome = setup::personal_outcome(
            &store,
            Some(&agent),
            Some(interval),
            no_scheduler,
            false,
            false,
            None,
            args.json,
            Some(&bin),
        )?;
        lines.extend(outcome.lines);
        let mut document = outcome.document;
        document["installed_bin"] = serde_json::json!(bin);
        document["config"] = serde_json::json!(config_path);
        document["account"] = serde_json::json!(operator);
        document["operator_user"] = serde_json::json!(operator);
        document["role"] = serde_json::json!("operator");
        document["already_set_up"] = serde_json::json!(false);
        document["setup_ran"] = serde_json::json!(true);
        document
    };
    let mut document = document;
    if let Some(path) = backup {
        document["reset_complete"] = serde_json::json!(true);
        document["reset_backup"] = serde_json::json!(path);
        document["reinstalled"] = serde_json::json!(true);
    }
    print_result(&document, &lines, args.json);
    Ok(0)
}

fn install_protected_keyspout(
    args: &InstallArgs,
    discovery: Option<Discovery>,
    owner: Account,
) -> Result<i32, KspError> {
    setup::validate_keyspout_identity(&owner, protected::current_uid())?;
    setup::validate_and_prepare_keyspout_home(&owner)?;
    let root = match &discovery {
        Some(discovery) => PathBuf::from(&discovery.binding.store_root),
        None => protected::store_root_for(&owner),
    };
    let fallback = discovery
        .as_ref()
        .map(|discovery| discovery.binding.operator_account.clone());
    let operator = setup::resolve_operator_account(
        &owner,
        fallback.as_deref(),
        args.operator.as_deref(),
        &root,
    )?;
    let existing = config::load(&root)?;
    // The armed schedule determines proof admission, even if config has drifted.
    let repair_store = if args.scheduler {
        discovery
            .as_ref()
            .map(Discovery::validate_for_keyspout)
            .transpose()?
    } else {
        None
    };
    let interval = if let Some(store) = &repair_store {
        let schedule = store
            .read_schedule()?
            .filter(|schedule| schedule.interval_secs > 0)
            .ok_or_else(|| KspError::Usage("missing or invalid Protected sweep schedule".into()))?;
        if args
            .interval_secs
            .is_some_and(|secs| secs != schedule.interval_secs)
        {
            return Err(KspError::Usage(
                "scheduler repair must preserve the armed interval".into(),
            ));
        }
        schedule.interval_secs
    } else {
        args.interval_secs
            .or_else(|| existing.as_ref().and_then(|cfg| cfg.interval_secs))
            .filter(|secs| *secs > 0)
            .unwrap_or(setup::DEFAULT_INTERVAL_SECS)
    };
    let saved_opt_out = existing
        .as_ref()
        .and_then(|cfg| cfg.no_scheduler)
        .unwrap_or(false);
    let no_scheduler = args.no_scheduler || (!args.scheduler && saved_opt_out);
    let already = discovery.is_some();
    let bin = installed_binary()?;
    let config_path = config::config_path(&root);
    let mut summary = vec![
        "Detected mode: Protected (Keyspout app)".to_string(),
        format!("Keyspout app: {} (UID {})", owner.name, owner.uid),
        format!("Operator: {} (UID {})", operator.name, operator.uid),
        format!("OS-level ksp: {}", bin.display()),
        format!("Write configuration: {}", config_path.display()),
        "Protected mode: the Keyspout app owns the vault; the Operator and Operator Agents cannot open it.".to_string(),
    ];
    if repair_store.is_some() {
        summary.push(format!(
            "Reload the Protected sweep job every {interval}s and run it on load."
        ));
    }
    if already {
        summary.push(format!(
            "Protected mode is already set up at {}; setup will not run again.",
            root.display()
        ));
    } else {
        summary.push(format!(
            "Run Protected setup: store root {}, sweep every {interval}s{}",
            root.display(),
            if no_scheduler {
                " (no sweep job)"
            } else {
                ", discovery marker and launchd user job"
            }
        ));
    }
    confirm_install(args.yes, args.confirm.as_deref(), args.json, &summary)?;
    if let Some(store) = repair_store {
        let job = scheduler::install_protected(&store, &owner.home, &bin, interval)?;
        if !job.loaded {
            return Err(KspError::Io(job.fallback_sentence()));
        }
    }
    config::update(&root, |cfg| {
        cfg.mode = Some(Mode::Protected);
        cfg.role = Some("keyspout".to_string());
        cfg.operator_user = Some(operator.name.clone());
        cfg.interval_secs = Some(interval);
        cfg.no_scheduler = Some(no_scheduler);
        cfg.installed_bin = Some(bin.display().to_string());
    })?;
    let mut lines = vec![
        binary_line(&bin),
        format!("Configuration written at {}", config_path.display()),
    ];
    let document = if already {
        let discovery = discovery.expect("checked above");
        lines.push(format!(
            "Protected mode is already set up at {}; the vault was not changed.",
            root.display()
        ));
        lines.push("Next: the Operator signs in and runs `ksp install`, then `ksp status`.".into());
        serde_json::json!({
            "ok": true,
            "mode": "protected",
            "role": "keyspout",
            "account": owner.name,
            "operator_user": operator.name,
            "keyspout_account": owner.name,
            "keyspout_uid": owner.uid,
            "operator_uid": operator.uid,
            "home": root,
            "vault_id": discovery.binding.vault_id,
            "sweep_interval_secs": interval,
            "installed_bin": bin,
            "config": config_path,
            "already_set_up": true,
            "setup_ran": false,
            "next": "the Operator signs in and runs `ksp install`, then `ksp status`",
        })
    } else {
        let outcome = setup::protected_outcome(
            None,
            Some(interval),
            no_scheduler,
            false,
            false,
            None,
            args.json,
            Some(&operator.name),
        )?;
        if args.scheduler && outcome.document["sweeper_job_loaded"] != true {
            return Err(KspError::Io(
                "Protected sweep job failed to load. Retry install --scheduler to repair it."
                    .into(),
            ));
        }
        lines.extend(outcome.lines);
        lines.push(format!(
            "Operator next: sign in as '{}' and run `ksp install`, then `ksp status`.",
            operator.name
        ));
        let mut document = outcome.document;
        document["installed_bin"] = serde_json::json!(bin);
        document["config"] = serde_json::json!(config_path);
        document["role"] = serde_json::json!("keyspout");
        document["already_set_up"] = serde_json::json!(false);
        document["setup_ran"] = serde_json::json!(true);
        document
    };
    print_result(&document, &lines, args.json);
    Ok(0)
}

fn install_protected_operator(args: &InstallArgs, discovery: Discovery) -> Result<i32, KspError> {
    let operator = protected::lookup_account(&discovery.binding.operator_account)?;
    if operator.uid != discovery.binding.operator_uid || !discovery.is_operator() {
        return Err(KspError::Usage(
            "install must run as the Operator account named by the Protected binding".into(),
        ));
    }
    let root = ops::personal_home().unwrap_or_else(|_| operator.home.join(".keyspout"));
    let bin = installed_binary()?;
    let config_path = config::config_path(&root);
    let summary = vec![
        "Detected mode: Protected (Operator)".to_string(),
        format!("Operator: {} (UID {})", operator.name, operator.uid),
        format!("Keyspout app: {}", discovery.binding.keyspout_account),
        format!("OS-level ksp: {}", bin.display()),
        format!("Write configuration: {}", config_path.display()),
        "No vault or setup runs in the Operator account.".to_string(),
    ];
    confirm_install(args.yes, args.confirm.as_deref(), args.json, &summary)?;
    config::update(&root, |cfg| {
        cfg.mode = Some(Mode::Protected);
        cfg.role = Some("operator".to_string());
        cfg.operator_user = Some(operator.name.clone());
        cfg.installed_bin = Some(bin.display().to_string());
    })?;
    let lines = vec![
        binary_line(&bin),
        format!("Configuration written at {}", config_path.display()),
        "No vault or setup runs in the Operator account.".to_string(),
        "Next: run `ksp status`; enroll an agent with `ksp agent enroll NAME` and create signed share requests with `ksp share request NAME --agent NAME`.".to_string(),
    ];
    let document = serde_json::json!({
        "ok": true,
        "mode": "protected",
        "role": "operator",
        "account": operator.name,
        "operator_user": operator.name,
        "keyspout_account": discovery.binding.keyspout_account,
        "home": root,
        "vault_id": discovery.binding.vault_id,
        "installed_bin": bin,
        "config": config_path,
        "already_set_up": true,
        "setup_ran": false,
        "next": "run `ksp status`; enroll an agent with `ksp agent enroll NAME` and create signed share requests with `ksp share request NAME --agent NAME`",
    });
    print_result(&document, &lines, args.json);
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_detects_personal_protected_keyspout_and_operator_roles() {
        assert_eq!(
            classify(None, None, Some(502), 501, None).unwrap(),
            Detected::Personal
        );
        assert_eq!(
            classify(None, None, Some(501), 501, None).unwrap(),
            Detected::ProtectedKeyspout
        );
        assert_eq!(
            classify(Some(ModeChoice::Personal), None, Some(501), 501, None).unwrap(),
            Detected::Personal
        );
        assert_eq!(
            classify(Some(ModeChoice::Protected), None, Some(501), 501, None).unwrap(),
            Detected::ProtectedKeyspout
        );
        assert_eq!(
            classify(None, Some(BoundRole::Keyspout), Some(501), 501, None).unwrap(),
            Detected::ProtectedKeyspout
        );
        assert_eq!(
            classify(None, Some(BoundRole::Operator), Some(501), 502, None).unwrap(),
            Detected::ProtectedOperator
        );
        assert_eq!(
            classify(None, None, Some(501), 501, Some(ModeChoice::Protected)).unwrap(),
            Detected::ProtectedKeyspout
        );
    }

    #[test]
    fn classify_refuses_an_explicit_personal_install_on_a_bound_machine() {
        let err = classify(
            Some(ModeChoice::Personal),
            Some(BoundRole::Keyspout),
            Some(501),
            501,
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("bound to Protected mode"), "{err}");
        let err = classify(None, Some(BoundRole::Other), Some(501), 503, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("neither the Keyspout app account"), "{err}");
    }

    #[test]
    fn classify_requires_the_keyspout_account_for_protected_install() {
        let err = classify(Some(ModeChoice::Protected), None, None, 501, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not exist"), "{err}");
        let err = classify(Some(ModeChoice::Protected), None, Some(501), 502, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("must run as the Keyspout app"), "{err}");
    }

    #[test]
    fn os_binary_match_accepts_only_the_os_level_paths() {
        assert_eq!(
            os_binary_match(
                Path::new("/usr/local/bin/ksp"),
                Path::new("/usr/local/bin/ksp")
            ),
            Some(PathBuf::from("/usr/local/bin/ksp"))
        );
        assert_eq!(
            os_binary_match(
                Path::new("/opt/homebrew/bin/ksp"),
                Path::new("/opt/homebrew/bin/ksp")
            ),
            Some(PathBuf::from("/opt/homebrew/bin/ksp"))
        );
        assert_eq!(
            os_binary_match(
                Path::new("/Users/me/.local/bin/ksp"),
                Path::new("/Users/me/.local/bin/ksp")
            ),
            None
        );
        assert_eq!(
            os_binary_match(
                Path::new("/Users/Shared/ksp"),
                Path::new("/Users/Shared/ksp")
            ),
            None
        );
    }
}
