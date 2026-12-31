//! `ksp setup`: create the store, the vault, the sweep schedule, and run the
//! first sweep. Personal mode also creates the first agent key; Protected mode
//! creates no agent and agents enroll explicitly.
//!
//! Personal mode runs in the Operator's own account. Protected mode runs as
//! the Keyspout app (`keyspout`) and serves the Operator's account. Operator
//! Agents run as the Operator and use approved signed requests. No setup path
//! asks for an extra privileged account or runs an elevated command.
//!
//! Both modes offer a reset when a vault already exists: the vault is backed
//! up in full, the backup is verified, and only then is the store deleted.
//! Reset only resets in both modes: it leaves a clean store and never
//! reinstalls a vault. Run `ksp setup` again for a fresh vault.

use std::fs;
use std::io::IsTerminal;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use keyspout_core::agent;
use keyspout_core::protected::{BINDING_VERSION, Mode, PROTECTED_ACCOUNT, ProtectedBinding};
use keyspout_core::token;
use keyspout_core::vault::Vault;
use keyspout_store::{Schedule, Store};

use crate::ops::{self, KspError, now};
use crate::protected;
use crate::{config, reset, scheduler, share};

/// The interval a sweep is scheduled at, unless `--interval-secs` overrides it.
pub const DEFAULT_INTERVAL_SECS: u64 = 3600;

/// What setup produced: the JSON document for `--json` and the prose lines
/// for a human. Keeping both lets `ksp install` merge its own fields into one
/// document instead of printing two JSON objects.
pub(crate) struct SetupOutcome {
    pub document: serde_json::Value,
    pub lines: Vec<String>,
}

fn print_outcome(outcome: SetupOutcome, json: bool) -> i32 {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&outcome.document).unwrap_or_default()
        );
    } else {
        for line in &outcome.lines {
            println!("{line}");
        }
    }
    0
}

/// Resolve the first-agent name and sweep interval from the arguments, then
/// from the saved configuration, then from the built-in defaults.
pub(crate) fn apply_config_defaults(
    agent: Option<&str>,
    interval: Option<u64>,
    root: &Path,
) -> Result<(String, u64), KspError> {
    let config = config::load(root)?;
    let agent = agent
        .map(str::to_string)
        .or_else(|| config.as_ref().and_then(|c| c.agent.clone()))
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "cursor".to_string());
    let interval = interval
        .or_else(|| config.as_ref().and_then(|c| c.interval_secs))
        .filter(|secs| *secs > 0)
        .unwrap_or(DEFAULT_INTERVAL_SECS);
    Ok((agent, interval))
}

const JOURNAL_NAME: &str = "setup-journal.json";

/// Printed before the mode choice. ASCII only.
pub const PERSONAL_EXPLANATION: &str = "\
1. Personal - this OS account only
   Keyspout seals every value with a key derived from your vault password and
   stores the vault under your home directory. File permissions keep other OS
   accounts out, but you and your Operator Agents are the same OS user: an
   Operator Agent can read the store files, so protection depends on the vault
   password and on the Operator Agent not being told it.";

/// Printed before the mode choice. ASCII only.
pub const PROTECTED_EXPLANATION: &str = "\
2. Protected - a second OS account holds the secrets
   The Keyspout app account (keyspout) owns the vault; your Operator account
   reads only public metadata and signed request files and never the vault,
   agent private keys or live sharing state. An Operator Agent runs as the
   Operator and signs a share request; the Keyspout app reviews the exact
   secret record and decides it. No browser UI or `su` delivery is used.

Protected setup must run as the Keyspout app (keyspout), not as the Operator.
It needs no extra privileged account: create the Keyspout app account and the
Operator account as Standard accounts in System Settings.";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct SetupJournal {
    version: u32,
    mode: Mode,
    phase: String,
    keyspout_uid: u32,
    operator_uid: u32,
    operator_account: String,
    trusted_binary: String,
    vault_id: Option<String>,
    interval_secs: u64,
    no_scheduler: bool,
    created_at: u64,
}

/// Compatibility entry point for callers that already resolved a Personal
/// store. It performs Personal setup only.
#[allow(dead_code)]
pub fn run(
    store: &Store,
    agent_name: &str,
    interval_secs: u64,
    no_scheduler: bool,
    json: bool,
) -> Result<i32, KspError> {
    run_personal(
        store,
        Some(agent_name),
        Some(interval_secs),
        no_scheduler,
        false,
        false,
        None,
        json,
        None,
    )
}

/// Choose the mode when no Protected binding exists, or route a bound machine
/// to Protected setup as the Keyspout app. A reset in either mode deletes the
/// vault and stops without reinstalling.
pub fn dispatch(
    agent_name: Option<&str>,
    interval_secs: Option<u64>,
    no_scheduler: bool,
    reset: bool,
    yes: bool,
    confirm: Option<&str>,
    json: bool,
) -> Result<i32, KspError> {
    if let Some(discovery) = protected::discover()? {
        if discovery.is_keyspout() {
            return run_protected(
                Some(discovery),
                agent_name,
                interval_secs,
                no_scheduler,
                reset,
                yes,
                confirm,
                json,
                None,
            );
        }
        if discovery.is_operator() {
            return Err(KspError::Usage(
                "Protected setup runs as the Keyspout app (keyspout); sign in as that account to run setup. In this Operator account run `ksp install` instead."
                    .into(),
            ));
        }
        return Err(KspError::Usage(
            "Protected setup runs as the Keyspout app (keyspout); this account is neither the Keyspout app account nor the Operator account"
                .into(),
        ));
    }
    let store = ops::store()?;
    // A pending Protected setup (setup journal) or a verified staged
    // restore/migration copy is resumed as Protected even without a discovery
    // marker, before an existing vault can be mistaken for a Personal store.
    let pending_protected =
        journal_path(&store).exists() || store.root().join("migration-staged.json").is_file();
    if pending_protected {
        return run_protected(
            None,
            agent_name,
            interval_secs,
            no_scheduler,
            reset,
            yes,
            confirm,
            json,
            None,
        );
    }
    // An existing Personal store keeps its mode; only a fresh store asks.
    if store.is_setup() {
        return run_personal(
            &store,
            agent_name,
            interval_secs,
            no_scheduler,
            reset,
            yes,
            confirm,
            json,
            None,
        );
    }
    if reset {
        return Err(KspError::Usage(format!(
            "there is no vault to reset at {}; run `ksp setup` to create one",
            store.root().display()
        )));
    }
    let protected_choice = choose_mode()?;
    if protected_choice {
        return run_protected(
            None,
            agent_name,
            interval_secs,
            no_scheduler,
            reset,
            yes,
            confirm,
            json,
            None,
        );
    }
    run_personal(
        &store,
        agent_name,
        interval_secs,
        no_scheduler,
        reset,
        yes,
        confirm,
        json,
        None,
    )
}

fn choose_mode() -> Result<bool, KspError> {
    if protected::test_build()
        && let Ok(mode) = std::env::var(protected::SETUP_MODE_ENV)
    {
        match mode.as_str() {
            "protected" => return Ok(true),
            "personal" => return Ok(false),
            _ => {}
        }
    }
    if std::io::stdin().is_terminal() {
        println!("Where should your own secrets live?");
        println!("{PERSONAL_EXPLANATION}");
        println!();
        println!("{PROTECTED_EXPLANATION}");
        println!();
        println!("Enter 1 for Personal or 2 for Protected. Press Enter for Personal:");
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .map_err(|e| KspError::Io(e.to_string()))?;
        return Ok(line.trim() == "2");
    }
    Ok(false)
}

fn read_answer(prompt: &str) -> Result<String, KspError> {
    print!("{prompt}");
    use std::io::Write;
    std::io::stdout()
        .flush()
        .map_err(|e| KspError::Io(e.to_string()))?;
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| KspError::Io(e.to_string()))?;
    Ok(line.trim().to_string())
}

/// Ask whether to reset an existing vault. Returns true only for an explicit
/// choice of option 2.
fn offer_reset(root: &Path) -> Result<bool, KspError> {
    if !std::io::stdin().is_terminal() {
        return Ok(false);
    }
    println!("A vault already exists at {}.", root.display());
    println!("  1. Keep it and exit");
    println!("  2. Reset: back it up and delete it (run setup again for a fresh vault)");
    let answer = read_answer("Choice [1]: ")?;
    Ok(answer == "2")
}

fn confirm_reset(
    yes: bool,
    confirm: Option<&str>,
    root: &Path,
    backup: &Path,
    json: bool,
) -> Result<(), KspError> {
    let say = |line: String| {
        if json {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
    };
    say(format!("Backup written and verified: {}", backup.display()));
    say(format!(
        "Reset will delete the vault and all Keyspout state under {}, keeping {} and the configuration.",
        root.display(),
        backup.parent().unwrap_or(Path::new("backups")).display()
    ));
    if yes {
        return Ok(());
    }
    if let Some(phrase) = confirm {
        if phrase == "reset" {
            return Ok(());
        }
        return Err(KspError::Usage(
            "reset was not confirmed; nothing was deleted and the backup is kept".into(),
        ));
    }
    if !std::io::stdin().is_terminal() {
        return Err(KspError::Usage(
            "reset needs explicit confirmation; run it in a terminal, or pass `ksp setup --reset --confirm reset` (or `--yes` in a script)"
                .into(),
        ));
    }
    let answer = read_answer("Type reset to delete the vault: ")?;
    if answer != "reset" {
        return Err(KspError::Usage(
            "reset was not confirmed; nothing was deleted and the backup is kept".into(),
        ));
    }
    Ok(())
}

fn reset_password() -> Result<zeroize::Zeroizing<String>, KspError> {
    ops::password().map_err(|e| {
        KspError::Usage(format!(
            "reset needs the existing vault password to write the backup: {e}"
        ))
    })
}

#[allow(clippy::too_many_arguments)]
fn run_personal(
    store: &Store,
    agent_name: Option<&str>,
    interval_secs: Option<u64>,
    no_scheduler: bool,
    reset: bool,
    yes: bool,
    confirm: Option<&str>,
    json: bool,
    binary: Option<&Path>,
) -> Result<i32, KspError> {
    let outcome = personal_outcome(
        store,
        agent_name,
        interval_secs,
        no_scheduler,
        reset,
        yes,
        confirm,
        json,
        binary,
    )?;
    Ok(print_outcome(outcome, json))
}

/// Create a Personal store and return what was written. `binary` is the
/// installed `ksp` path for the sweep job; `None` uses this process's path.
#[allow(clippy::too_many_arguments)]
pub(crate) fn personal_outcome(
    store: &Store,
    agent_name: Option<&str>,
    interval_secs: Option<u64>,
    no_scheduler: bool,
    reset: bool,
    yes: bool,
    confirm: Option<&str>,
    json: bool,
    binary: Option<&Path>,
) -> Result<SetupOutcome, KspError> {
    let (agent_name_string, interval_secs) =
        apply_config_defaults(agent_name, interval_secs, store.root())?;
    let agent_name = agent_name_string.as_str();
    if store.is_setup() {
        let wants_reset = if reset {
            true
        } else {
            offer_reset(store.root())?
        };
        if !wants_reset {
            return Err(KspError::Usage(
                "this store is already set up; run `ksp status` to see it, or `ksp setup --reset` to back it up and delete it"
                    .into(),
            ));
        }
        let (backup, _password) = clear_personal(store, yes, confirm, json)?;
        let document = serde_json::json!({
            "ok": true,
            "home": store.root(),
            "mode": "personal",
            "config": config::config_path(store.root()),
            "reset_backup": backup,
            "reset_complete": true,
            "next": "run `ksp setup` to install a fresh vault",
        });
        let lines = vec![
            format!("Reset complete. Backup kept at {}", backup.display()),
            format!(
                "The vault and all Keyspout state under {} were deleted; the configuration is kept.",
                store.root().display()
            ),
            "Next: run `ksp setup` (or `ksp install`) to install a fresh vault.".into(),
        ];
        return Ok(SetupOutcome { document, lines });
    }

    let password = ops::new_password()?;
    let _lock = store.lock()?;
    store.ensure()?;
    let (vault_file, _vault) = Vault::create(&password)?;
    store.write_vault(&vault_file)?;

    let (agent_file, _agent) = agent::create(agent_name, now())?;
    store.write_agent(&agent_file)?;

    let schedule = Schedule {
        interval_secs,
        command: "ksp sweep".to_string(),
    };
    store.write_schedule(&schedule)?;
    let proof = share::sweep(store, now())?;
    let job = scheduler::install(store, interval_secs, no_scheduler, binary)?;
    drop(_lock);

    config::update(store.root(), |cfg| {
        cfg.mode = Some(Mode::Personal);
        cfg.role = Some("operator".to_string());
        if let Some(name) = config::current_user_name() {
            cfg.operator_user = Some(name);
        }
        cfg.agent = Some(agent_name.to_string());
        cfg.interval_secs = Some(interval_secs);
        cfg.no_scheduler = Some(no_scheduler);
    })?;

    let job_path = job.as_ref().map(|j| j.path.clone());
    let job_loaded = job.as_ref().map(|j| j.loaded);
    let job_next = job.as_ref().and_then(|j| {
        if j.loaded {
            None
        } else {
            Some(j.fallback_sentence())
        }
    });
    let document = serde_json::json!({
        "ok": true,
        "home": store.root(),
        "vault_id": vault_file.id,
        "agent": agent_name,
        "mode": "personal",
        "config": config::config_path(store.root()),
        "sweep_interval_secs": interval_secs,
        "sweep_removed": proof.removed.len(),
        "sweeper_job": job_path,
        "sweeper_job_loaded": job_loaded,
        "sweeper_next": job_next,
        "next": "ksp import ./path/to/.env",
    });
    let mut lines = Vec::new();
    lines.push("Done. Sweeper scheduled and first sweep complete.".into());
    match (&job, &job_next) {
        (Some(j), Some(next)) if !j.loaded => lines.push(next.clone()),
        (Some(j), None) => lines.push(format!(
            "Sweep job installed at {}. It runs `ksp sweep` every {interval_secs}s.",
            j.path.display()
        )),
        (None, _) => lines.push(format!(
            "No system sweep job was installed; run `ksp sweep` yourself every {interval_secs}s or `ksp setup` without `--no-scheduler`."
        )),
        (Some(j), Some(_)) => lines.push(format!("Sweep job installed at {}.", j.path.display())),
    }
    lines.push(format!("Your vault is at {}", store.root().display()));
    lines.push("Next: ksp import ./path/to/.env".into());
    Ok(SetupOutcome { document, lines })
}

fn journal_path(store: &Store) -> PathBuf {
    store.root().join(JOURNAL_NAME)
}

fn save_journal(store: &Store, journal: &SetupJournal) -> Result<(), KspError> {
    let bytes = serde_json::to_vec_pretty(journal).map_err(|e| KspError::Format(e.to_string()))?;
    keyspout_store::write_private(&journal_path(store), &bytes)?;
    Ok(())
}

fn remove_journal(store: &Store) {
    let _ = fs::remove_file(journal_path(store));
}

pub(crate) fn validate_keyspout_identity(
    owner: &protected::Account,
    current_uid: u32,
) -> Result<(), KspError> {
    if current_uid != owner.uid {
        return Err(KspError::Usage(format!(
            "Protected setup must run as the Keyspout app '{}' (UID {}); this account is not the Keyspout app account",
            owner.name, owner.uid
        )));
    }
    if owner.is_admin {
        return Err(KspError::Usage(format!(
            "the Keyspout app account '{}' must not be in the `admin` group; turn off Allow this user to administer this computer in System Settings",
            owner.name
        )));
    }
    Ok(())
}

fn validate_operator_account(
    owner: &protected::Account,
    operator: &protected::Account,
) -> Result<(), KspError> {
    if operator.uid == owner.uid || operator.uid == 0 {
        return Err(KspError::Usage(format!(
            "the Operator account '{}' must be a distinct non-root account",
            operator.name
        )));
    }
    Ok(())
}

pub(crate) fn owner_account_and_root() -> Result<(protected::Account, PathBuf), KspError> {
    let owner = protected::lookup_account(PROTECTED_ACCOUNT).map_err(|_| {
        KspError::Usage(format!(
            "the OS account '{PROTECTED_ACCOUNT}' does not exist; create the Keyspout app account as a Standard account in System Settings, then sign in as it"
        ))
    })?;
    validate_keyspout_identity(&owner, protected::current_uid())?;
    validate_and_prepare_keyspout_home(&owner)?;
    let root = protected::store_root_for(&owner);
    Ok((owner, root))
}

/// The Keyspout app account home must be traversable by the Operator (0711)
/// without being listable or writable. Setup may tighten a safe wider mode to
/// 0711 because the Keyspout app owns the home; an ACL, symlink, wrong owner
/// or group/other write bit refuses with the exact path.
pub(crate) fn validate_and_prepare_keyspout_home(
    owner: &protected::Account,
) -> Result<(), KspError> {
    let meta = fs::symlink_metadata(&owner.home)
        .map_err(|e| KspError::Io(format!("{}: {e}", owner.home.display())))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(KspError::Usage(format!(
            "the Keyspout home {} is not a directory; create a Standard account named '{}' in System Settings",
            owner.home.display(),
            owner.name
        )));
    }
    if meta.uid() != owner.uid {
        return Err(KspError::Usage(format!(
            "the Keyspout home {} is not owned by '{}'; fix ownership before Protected setup",
            owner.home.display(),
            owner.name
        )));
    }
    if protected::has_extended_acl(&owner.home)? {
        return Err(KspError::Usage(format!(
            "the Keyspout home {} carries an extended ACL; remove it so the mode is 0711",
            owner.home.display()
        )));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(KspError::Usage(format!(
            "the Keyspout home {} is writable by group or others; run `chmod 711 {}` as the Keyspout app",
            owner.home.display(),
            owner.home.display()
        )));
    }
    if meta.mode() & 0o777 != 0o711 {
        fs::set_permissions(&owner.home, fs::Permissions::from_mode(0o711)).map_err(|e| {
            KspError::Io(format!(
                "could not set the Keyspout home {} to 0711: {e}",
                owner.home.display()
            ))
        })?;
    }
    Ok(())
}

/// Pick the Operator account name from the most explicit source first:
/// `--operator`, `KSP_OPERATOR_USER`, the existing binding or marker, the
/// saved configuration, and finally a test-build candidate.
fn choose_operator_name(
    explicit: Option<String>,
    env: Option<String>,
    fallback: Option<String>,
    config: Option<String>,
) -> Option<String> {
    [explicit, env, fallback, config]
        .into_iter()
        .flatten()
        .find(|name| !name.is_empty())
}

/// Resolve the Operator account from the flag, environment, binding, saved
/// configuration or terminal prompt, then validate it against the account
/// record.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_operator_account(
    owner: &protected::Account,
    fallback: Option<&str>,
    explicit: Option<&str>,
    root: &Path,
) -> Result<protected::Account, KspError> {
    let from_config = config::operator_user(root)?;
    let mut name = choose_operator_name(
        explicit.filter(|s| !s.is_empty()).map(str::to_string),
        std::env::var("KSP_OPERATOR_USER")
            .ok()
            .filter(|s| !s.is_empty()),
        fallback.filter(|s| !s.is_empty()).map(str::to_string),
        from_config,
    );
    if name.is_none() && protected::test_build() {
        for candidate in ["myuser", "operator", "tester"] {
            if let Ok(acc) = protected::lookup_account(candidate)
                && acc.uid != owner.uid
                && acc.uid != 0
            {
                name = Some(candidate.to_string());
                break;
            }
        }
    }
    let name = match name {
        Some(name) => name,
        None if std::io::stdin().is_terminal() => {
            println!(
                "Protected setup is running as the Keyspout app '{}'.",
                owner.name
            );
            read_answer("Operator account name (the account where Operator Agents run): ")?
        }
        None => {
            return Err(KspError::Usage(
                "Protected setup needs the Operator account name; set KSP_OPERATOR_USER or run in a terminal"
                    .into(),
            ));
        }
    };
    if name.is_empty() {
        return Err(KspError::Usage(
            "Protected setup needs the Operator account name; set KSP_OPERATOR_USER or run in a terminal"
                .into(),
        ));
    }
    let operator = protected::lookup_account(&name).map_err(|_| {
        KspError::Usage(format!(
            "the Operator account '{name}' does not exist; create it as a Standard account in System Settings"
        ))
    })?;
    validate_operator_account(owner, &operator)?;
    Ok(operator)
}

fn trusted_binary_path(
    owner: &protected::Account,
    operator: &protected::Account,
) -> Result<PathBuf, KspError> {
    if protected::test_build()
        && let Ok(path) = std::env::var("KSP_PROTECTED_TRUSTED_BIN")
        && !path.is_empty()
    {
        return protected::validate_os_binary(&PathBuf::from(path), owner.uid, operator.uid);
    }
    let candidates: Vec<PathBuf> = protected::OS_BINARY_PATHS
        .iter()
        .map(PathBuf::from)
        .collect();
    let current = std::env::current_exe().ok();
    let current_canonical = current
        .as_ref()
        .and_then(|path| fs::canonicalize(path).ok());
    // Prefer the OS-level path that matches the binary running setup. The
    // binding keeps that stable path, not a versioned Homebrew Cellar path.
    for candidate in &candidates {
        let candidate_canonical = fs::canonicalize(candidate).ok();
        if current_canonical.is_some() && candidate_canonical == current_canonical {
            return protected::validate_os_binary(candidate, owner.uid, operator.uid);
        }
    }
    if let Some(current) = &current
        && let Ok(checked) = protected::validate_os_binary(current, owner.uid, operator.uid)
    {
        return Ok(checked);
    }
    for candidate in &candidates {
        if candidate.exists() {
            return protected::validate_os_binary(candidate, owner.uid, operator.uid);
        }
    }
    Err(KspError::Usage(format!(
        "install the single ksp binary at {} or {} (Homebrew's default), owned by root or an OS account other than '{}' and '{}', then rerun setup as '{}'",
        candidates[0].display(),
        candidates[1].display(),
        owner.name,
        operator.name,
        owner.name
    )))
}

/// Test-build interruption hook: stop after a checkpoint is recorded so the
/// guest can prove the next run resumes without overwriting the vault.
fn stop_after_checkpoint(phase: &str) -> Result<(), KspError> {
    if protected::test_build()
        && std::env::var("KSP_PROTECTED_SETUP_STOP_AFTER")
            .ok()
            .as_deref()
            == Some(phase)
    {
        return Err(KspError::Usage(format!(
            "setup stopped after the {phase} checkpoint for interruption testing; rerun setup to resume"
        )));
    }
    Ok(())
}

fn preserved_under_root(root: &Path) -> Vec<PathBuf> {
    let mut preserved = Vec::new();
    if root.join(config::CONFIG_FILE).is_file() {
        preserved.push(PathBuf::from(config::CONFIG_FILE));
    }
    preserved
}

/// The outcome of a Protected reset: the vault and binding are gone and no
/// fresh vault is installed until the Keyspout app runs `ksp setup` again.
fn protected_reset_outcome(root: &Path, backup: PathBuf) -> SetupOutcome {
    let document = serde_json::json!({
        "ok": true,
        "home": root,
        "mode": "protected",
        "config": config::config_path(root),
        "reset_backup": backup,
        "reset_complete": true,
        "next": "run `ksp setup` as the Keyspout app to install a fresh Protected vault",
    });
    let lines = vec![
        format!("Reset complete. Backup kept at {}", backup.display()),
        format!(
            "The vault and all Keyspout state under {} were deleted; the configuration is kept.",
            root.display()
        ),
        "Next: run `ksp setup` (or `ksp install`) as the Keyspout app to install a fresh Protected vault."
            .into(),
    ];
    SetupOutcome { document, lines }
}

/// Reset an existing Protected store after its backup is verified. The caller
/// returns the reset outcome and never continues to fresh setup.
fn reset_protected(
    store: &Store,
    owner: &protected::Account,
    root: &Path,
    yes: bool,
    confirm: Option<&str>,
    json: bool,
) -> Result<PathBuf, KspError> {
    let password = reset_password()?;
    reset::ensure_backups_dir(root)?;
    let backup = reset::backup_path(root, now(), "");
    let info = reset::create_full_backup(store, &backup, &password, now())?;
    if info.vault_id.is_empty() {
        return Err(KspError::Usage(
            "the reset backup verification returned no vault id; nothing was deleted".into(),
        ));
    }
    let expected = store.read_binding()?;
    reset::verify_full_backup(&backup, &password, expected.as_ref())?;
    confirm_reset(yes, confirm, root, &backup, json)?;
    let preserve = preserved_under_root(root);
    let (_deleted, _preserved) = reset::clear_store(root, &preserve)?;
    // The root remains with the backups directory and the configuration.
    scheduler::remove(&owner.home, true).map_err(|e| {
        KspError::Usage(format!(
            "the store was reset but the Protected sweep job could not be removed: {e}"
        ))
    })?;
    Ok(backup)
}

#[allow(clippy::too_many_arguments)]
fn run_protected(
    existing: Option<protected::Discovery>,
    agent_name: Option<&str>,
    interval_secs: Option<u64>,
    no_scheduler: bool,
    reset: bool,
    yes: bool,
    confirm: Option<&str>,
    json: bool,
    operator_hint: Option<&str>,
) -> Result<i32, KspError> {
    if agent_name.is_some() {
        return Err(KspError::Usage(
            "Protected setup does not create an agent key; omit --agent and enroll an agent after setup with `ksp agent enroll <name>`"
                .into(),
        ));
    }
    let outcome = protected_outcome(
        existing,
        interval_secs,
        no_scheduler,
        reset,
        yes,
        confirm,
        json,
        operator_hint,
    )?;
    Ok(print_outcome(outcome, json))
}

/// Create a Protected store and return what was written.
#[allow(clippy::too_many_arguments)]
pub(crate) fn protected_outcome(
    existing: Option<protected::Discovery>,
    interval_secs: Option<u64>,
    no_scheduler: bool,
    reset: bool,
    yes: bool,
    confirm: Option<&str>,
    json: bool,
    operator_hint: Option<&str>,
) -> Result<SetupOutcome, KspError> {
    let (owner, root) = owner_account_and_root()?;
    let interval_secs = interval_secs
        .or_else(|| {
            config::load(&root)
                .ok()
                .flatten()
                .and_then(|cfg| cfg.interval_secs)
        })
        .filter(|secs| *secs > 0)
        .unwrap_or(DEFAULT_INTERVAL_SECS);
    let old_binding = if root.exists() {
        Store::at(&root).read_binding().ok().flatten()
    } else {
        None
    };
    let operator_fallback = old_binding
        .as_ref()
        .map(|b| b.operator_account.clone())
        .or_else(|| {
            existing
                .as_ref()
                .map(|d| d.binding.operator_account.clone())
        });
    let operator =
        resolve_operator_account(&owner, operator_fallback.as_deref(), operator_hint, &root)?;
    let trusted_binary = trusted_binary_path(&owner, &operator)?;
    let store = Store::protected_at(&root, owner.uid, operator.uid);

    let journal_exists = journal_path(&store).exists();
    let has_any_state = store.is_setup() || old_binding.is_some();

    if reset {
        if !has_any_state {
            return Err(KspError::Usage(
                "there is no Protected vault to reset on this machine".into(),
            ));
        }
        let backup = reset_protected(&store, &owner, &root, yes, confirm, json)?;
        return Ok(protected_reset_outcome(&root, backup));
    } else if !journal_exists {
        if old_binding.is_some() {
            if offer_reset(&root)? {
                let backup = reset_protected(&store, &owner, &root, yes, confirm, json)?;
                return Ok(protected_reset_outcome(&root, backup));
            } else {
                return Err(KspError::Usage(
                    "the protected store is already set up; run `ksp status` to see it, or `ksp setup --reset` to back it up and start fresh"
                        .into(),
                ));
            }
        } else if store.is_setup() {
            // A vault without a binding or journal is either a verified staged
            // restore/migration copy to adopt or an orphan needing reset.
            match protected::staged_migration(&store)? {
                Some(vault_id) => {
                    let vault = store.read_vault()?;
                    if vault.id != vault_id {
                        return Err(KspError::Usage(
                            "the staged migration marker does not match the vault at the protected path"
                                .into(),
                        ));
                    }
                }
                None => {
                    if offer_reset(&root)? {
                        let backup = reset_protected(&store, &owner, &root, yes, confirm, json)?;
                        return Ok(protected_reset_outcome(&root, backup));
                    } else {
                        return Err(KspError::Usage(
                            "a vault exists at the Protected store without a binding; run `ksp setup --reset --confirm reset` to back it up and start fresh, or migrate it with `ksp migrate`"
                                .into(),
                        ));
                    }
                }
            }
        }
    }
    if root.exists() {
        store.validate_protected_tree()?;
    }
    let initial_binding = ProtectedBinding {
        version: BINDING_VERSION,
        mode: Mode::Protected,
        keyspout_account: owner.name.clone(),
        keyspout_uid: owner.uid,
        operator_account: operator.name.clone(),
        operator_uid: operator.uid,
        vault_id: String::new(),
        trusted_binary: trusted_binary.to_string_lossy().to_string(),
        store_root: root.to_string_lossy().to_string(),
        issuer_pub: String::new(),
        created_at: now(),
    };
    protected::ensure_protected_layout(&store, &initial_binding)?;
    let lock = store.lock()?;
    if store.read_binding()?.is_some() && !journal_path(&store).exists() {
        return Err(KspError::Usage(
            "another setup already published the protected binding; refusing a duplicate setup"
                .into(),
        ));
    }
    let mut journal = if journal_path(&store).exists() {
        let text = fs::read_to_string(journal_path(&store))
            .map_err(|e| KspError::Io(format!("setup journal: {e}")))?;
        let journal: SetupJournal = serde_json::from_str(&text)
            .map_err(|e| KspError::Format(format!("setup journal: {e}")))?;
        if journal.version != 2 {
            return Err(KspError::Usage(
                "the setup journal has an unsupported format; run `ksp setup --reset --yes` to start fresh"
                    .into(),
            ));
        }
        if journal.phase == "active" {
            return Err(KspError::Usage(
                "the protected setup is already active; refusing a duplicate setup".into(),
            ));
        }
        if journal.keyspout_uid != owner.uid || journal.operator_uid != operator.uid {
            return Err(KspError::Usage(
                "the setup journal names different OS accounts; refuse to resume it".into(),
            ));
        }
        journal
    } else {
        let journal = SetupJournal {
            version: 2,
            mode: Mode::Protected,
            phase: "account_ready".into(),
            keyspout_uid: owner.uid,
            operator_uid: operator.uid,
            operator_account: operator.name.clone(),
            trusted_binary: trusted_binary.to_string_lossy().to_string(),
            vault_id: None,
            interval_secs,
            no_scheduler,
            created_at: now(),
        };
        save_journal(&store, &journal)?;
        stop_after_checkpoint("account_ready")?;
        journal
    };

    let password = ops::new_password()?;
    let vault = if store.read_vault().is_ok() {
        let file = store.read_vault()?;
        let vault = Vault::open(&file, &password).map_err(|_| {
            KspError::Usage(
                "a staged protected vault exists; enter its password to resume setup".into(),
            )
        })?;
        if let Some(staged_id) = journal.vault_id.as_deref()
            && staged_id != vault.id
        {
            return Err(KspError::Usage(
                "the staged protected vault id does not match the setup journal; refusing to resume"
                    .into(),
            ));
        }
        journal.vault_id = Some(vault.id.clone());
        vault
    } else {
        let (file, vault) = Vault::create(&password)?;
        store.write_vault(&file)?;
        journal.phase = "vault_staged".into();
        journal.vault_id = Some(vault.id.clone());
        save_journal(&store, &journal)?;
        stop_after_checkpoint("vault_staged")?;
        vault
    };
    let vault_file = store.read_vault()?;
    let schedule = Schedule {
        interval_secs: interval_secs.max(1),
        command: "ksp sweep".to_string(),
    };
    store.write_schedule(&schedule)?;
    let proof = protected::protected_sweep_locked(&store, now())?;
    journal.phase = "cleanup_ready".into();
    save_journal(&store, &journal)?;
    stop_after_checkpoint("cleanup_ready")?;

    let issuer_pub = STANDARD.encode(
        token::issuer_signing_key(&vault.key)
            .verifying_key()
            .to_bytes(),
    );
    let binding = ProtectedBinding {
        version: BINDING_VERSION,
        mode: Mode::Protected,
        keyspout_account: owner.name.clone(),
        keyspout_uid: owner.uid,
        operator_account: operator.name.clone(),
        operator_uid: operator.uid,
        vault_id: vault_file.id.clone(),
        trusted_binary: trusted_binary.to_string_lossy().to_string(),
        store_root: root.to_string_lossy().to_string(),
        issuer_pub,
        created_at: journal.created_at,
    };
    let marker = protected::marker_path(&root);
    protected::publish_marker(&marker, &binding)?;
    store.write_binding(&binding)?;
    protected::remove_staged_migration(&store);
    journal.phase = "active".into();
    journal.vault_id = Some(vault_file.id.clone());
    save_journal(&store, &journal)?;
    remove_journal(&store);
    drop(lock);
    drop(vault);

    config::update(&root, |cfg| {
        cfg.mode = Some(Mode::Protected);
        cfg.role = Some("keyspout".to_string());
        cfg.operator_user = Some(operator.name.clone());
        cfg.interval_secs = Some(interval_secs);
        cfg.no_scheduler = Some(no_scheduler);
    })?;

    // RunAtLoad needs a published binding and an unlocked store. A failed
    // bootstrap can now be retried through install without resetting the vault.
    let job = if no_scheduler {
        None
    } else {
        Some(scheduler::install_protected(
            &store,
            &owner.home,
            &trusted_binary,
            schedule.interval_secs,
        )?)
    };
    let job_path = job.as_ref().map(|j| j.path.clone());
    let job_loaded = job.as_ref().map(|j| j.loaded);
    let job_next = job.as_ref().and_then(|j| {
        if j.loaded {
            None
        } else {
            Some(j.fallback_sentence())
        }
    });
    let document = serde_json::json!({
        "ok": true,
        "home": root,
        "vault_id": vault_file.id,
        "mode": "protected",
        "config": config::config_path(&root),
        "keyspout_account": owner.name,
        "keyspout_uid": owner.uid,
        "operator_account": operator.name,
        "operator_uid": operator.uid,
        "trusted_binary": trusted_binary,
        "marker": marker,
        "sweep_interval_secs": interval_secs,
        "sweep_removed": proof.removed.len(),
        "sweeper_job": job_path,
        "sweeper_job_loaded": job_loaded,
        "sweeper_next": job_next,
        "next": "run `ksp import` as the Keyspout app; then enroll an agent and create, review and approve a signed share request",
    });
    let mut lines = Vec::new();
    lines.push("Done. Protected setup completed and first sweep recorded.".into());
    lines.push(format!("Keyspout app: {} (UID {})", owner.name, owner.uid));
    lines.push(format!(
        "Operator: {} (UID {})",
        operator.name, operator.uid
    ));
    lines.push(format!("Your vault is at {}", root.display()));
    lines.push(format!("Marker: {}", marker.display()));
    match (&job, &job_next) {
        (Some(j), Some(next)) if !j.loaded => lines.push(next.clone()),
        (Some(j), None) => lines.push(format!(
            "Protected sweep job installed at {}",
            j.path.display()
        )),
        (None, _) => lines.push(
            "No protected sweep job was installed; run `ksp sweep` as the Keyspout app".into(),
        ),
        (Some(j), Some(_)) => lines.push(format!(
            "Protected sweep job installed at {}",
            j.path.display()
        )),
    }
    lines.push(
        "Next: run `ksp import` as the Keyspout app; then enroll an agent and create, review and approve a signed share request."
            .into(),
    );
    Ok(SetupOutcome { document, lines })
}

/// Keep the same verified backup and confirmation sequence for both entry points.
fn clear_personal(
    store: &Store,
    yes: bool,
    confirm: Option<&str>,
    json: bool,
) -> Result<(PathBuf, zeroize::Zeroizing<String>), KspError> {
    let password = reset_password()?;
    let backup = reset::backup_path(store.root(), now(), "");
    let info = reset::create_full_backup(store, &backup, &password, now())?;
    if info.vault_id.is_empty() {
        return Err(KspError::Usage(
            "the reset backup verification returned no vault id; nothing was deleted".into(),
        ));
    }
    reset::verify_full_backup(&backup, &password, None)?;
    confirm_reset(yes, confirm, store.root(), &backup, json)?;
    let mut preserve = Vec::new();
    if store.root().join(config::CONFIG_FILE).is_file() {
        preserve.push(PathBuf::from(config::CONFIG_FILE));
    }
    let (_deleted, _preserved) = reset::clear_store(store.root(), &preserve)?;
    if let Some(home) = std::env::var_os("HOME")
        && store.root() == Path::new(&home).join(".keyspout")
    {
        scheduler::remove(Path::new(&home), false)?;
    }

    Ok((backup, password))
}

/// Install only after a confirmed Personal reset. Never repeat deletion on install failure.
pub fn reinstall_personal(confirm: Option<&str>, json: bool) -> Result<i32, KspError> {
    if protected::discover()?.is_some() {
        return Err(KspError::Usage(
            "reset --reinstall requires Personal mode".into(),
        ));
    }
    let store = ops::store()?;
    if !store.is_setup() {
        return Err(KspError::Usage("no Personal vault to reset".into()));
    }
    crate::install::installed_binary()?;
    config::load(store.root())?;
    let (backup, password) = clear_personal(&store, false, confirm, json)?;
    drop(password);
    eprintln!("Verified backup at {}", backup.display());
    crate::install::install_personal(
        &crate::install::InstallArgs {
            agent: None,
            interval_secs: None,
            no_scheduler: std::env::var_os("KSP_HOME").is_some(),
            scheduler: false,
            operator: None,
            yes: true,
            confirm: None,
            mode: Some(crate::install::ModeChoice::Personal),
            json,
        },
        Some(&backup),
    )
    .map_err(|error| {
        KspError::Usage(format!(
            "reset complete, backup at {}, run ksp install to retry setup ({error})",
            backup.display()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(name: &str, uid: u32, is_admin: bool) -> protected::Account {
        protected::Account {
            name: name.into(),
            uid,
            gid: 20,
            home: PathBuf::from(format!("/Users/{name}")),
            is_admin,
        }
    }

    fn temp_root(label: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("ksp-setup-test-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        path
    }

    #[test]
    fn operator_name_prefers_flag_then_env_then_binding_then_config() {
        let pick = |explicit: Option<&str>,
                    env: Option<&str>,
                    binding: Option<&str>,
                    config: Option<&str>| {
            choose_operator_name(
                explicit.map(str::to_string),
                env.map(str::to_string),
                binding.map(str::to_string),
                config.map(str::to_string),
            )
        };
        assert_eq!(
            pick(Some("flag"), Some("env"), Some("binding"), Some("config")),
            Some("flag".to_string())
        );
        assert_eq!(
            pick(None, Some("env"), Some("binding"), Some("config")),
            Some("env".to_string())
        );
        assert_eq!(
            pick(None, None, Some("binding"), Some("config")),
            Some("binding".to_string())
        );
        assert_eq!(
            pick(None, None, None, Some("config")),
            Some("config".to_string())
        );
        assert_eq!(
            pick(Some(""), None, None, Some("config")),
            Some("config".to_string())
        );
        assert_eq!(pick(None, None, None, None), None);
    }

    #[test]
    fn agent_and_interval_come_from_the_config_when_the_flags_are_absent() {
        let root = temp_root("defaults");
        let (agent, interval) = apply_config_defaults(None, None, &root).unwrap();
        assert_eq!(agent, "cursor");
        assert_eq!(interval, DEFAULT_INTERVAL_SECS);
        config::update(&root, |cfg| {
            cfg.agent = Some("build".to_string());
            cfg.interval_secs = Some(120);
        })
        .unwrap();
        let (agent, interval) = apply_config_defaults(None, None, &root).unwrap();
        assert_eq!(agent, "build");
        assert_eq!(interval, 120);
        let (agent, interval) = apply_config_defaults(Some("cursor"), Some(30), &root).unwrap();
        assert_eq!(agent, "cursor");
        assert_eq!(interval, 30);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn the_mode_prompt_explains_both_roles_without_ui_or_su() {
        assert!(PERSONAL_EXPLANATION.contains("Personal"));
        assert!(PERSONAL_EXPLANATION.contains("same OS user"));
        assert!(PERSONAL_EXPLANATION.contains("Operator Agent"));
        assert!(PROTECTED_EXPLANATION.contains("Keyspout app"));
        assert!(PROTECTED_EXPLANATION.contains("Operator"));
        assert!(PROTECTED_EXPLANATION.contains("Operator Agent"));
        let protected_flat = PROTECTED_EXPLANATION.replace('\n', " ");
        assert!(protected_flat.contains("never the vault"));
        assert!(protected_flat.contains("signed request"));
        assert!(protected_flat.contains("No browser UI"));
        assert!(PROTECTED_EXPLANATION.contains("no extra privileged account"));
        assert!(!PROTECTED_EXPLANATION.contains("extra privileged account name"));
    }

    #[test]
    fn protected_setup_rejects_an_admin_or_wrong_keyspout_identity() {
        let ok = account("keyspout", 502, false);
        validate_keyspout_identity(&ok, 502).unwrap();
        let err = validate_keyspout_identity(&ok, 501)
            .unwrap_err()
            .to_string();
        assert!(err.contains("must run as the Keyspout app"), "{err}");
        let admin = account("keyspout", 502, true);
        let err = validate_keyspout_identity(&admin, 502)
            .unwrap_err()
            .to_string();
        assert!(err.contains("must not be in the `admin` group"), "{err}");
    }

    #[test]
    fn operator_must_be_distinct_and_non_root() {
        let owner = account("keyspout", 502, false);
        validate_operator_account(&owner, &account("myuser", 503, false)).unwrap();
        validate_operator_account(&owner, &account("admin", 501, true)).unwrap();
        for bad in [account("keyspout", 502, false), account("root", 0, false)] {
            let err = validate_operator_account(&owner, &bad)
                .unwrap_err()
                .to_string();
            assert!(err.contains("distinct non-root account"), "{err}");
        }
    }
}
