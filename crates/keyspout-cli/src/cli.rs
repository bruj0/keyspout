//! The command surface: eight user commands and the internal ones.

use std::io::Read;
use std::path::PathBuf;

use clap::{Parser, Subcommand};

use keyspout_store::Store;

use crate::ops::{self, KspError};
use crate::{import, install, protected, protected_cmd, setup, share, team, ui};

#[derive(Parser)]
#[command(
    name = "ksp",
    version,
    about = "Keyspout: share secrets with agents",
    long_about = "Keyspout seals your secrets in a vault and shares one with an agent as a token \
                  only that agent can open."
)]
pub struct Cli {
    /// Print one JSON object instead of prose.
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Subcommand)]
pub enum Cmd {
    /// Back up and clear a Personal vault, then install a fresh vault.
    ///
    /// For a reset without reinstalling, use `ksp setup --reset`.
    Reset {
        /// Start a new Personal vault after verified backup and confirmation.
        #[arg(long, required = true)]
        reinstall: bool,
        /// Type reset to confirm deletion.
        #[arg(long)]
        confirm: Option<String>,
    },
    /// Encrypted, authenticated backup of the protected store (no agent keys or tokens).
    Backup {
        /// Destination file for the encrypted backup archive.
        out: PathBuf,
    },
    /// Verify and restore a protected backup into a fresh private directory.
    Restore {
        /// The encrypted backup archive.
        archive: PathBuf,
        /// Fresh directory to restore into; nothing live is replaced.
        #[arg(long)]
        into: Option<PathBuf>,
    },
    /// Migrate a Personal vault into a fresh Protected store as the Keyspout app.
    #[command(
        long_about = "Migrate a Personal vault into a fresh Protected store directory.\n\n\
Run this as the Keyspout app (keyspout) before the machine has a Protected binding. \
The command copies the vault, sealed name index, records, import ledger and sweep \
schedule into the target, authenticates every record, and reads the copy back. \
The Personal source is never modified or deleted. Agent keys, shares, review records \
and no sweep proof or binding are copied. After the staged copy is verified, run \
Protected setup (ksp setup) as the Keyspout app with the Operator account \
name to adopt it, or continue with the Protected setup steps. No extra \
privileged account is needed. The existing vault password is read from the \
terminal or from KSP_PASSPHRASE.",
        after_help = "Example (sign in as the Keyspout app, with the Operator myuser):\n  \
ksp migrate --from /Users/myuser/.keyspout --into /Users/keyspout/.keyspout\n\n\
Then run setup as the Keyspout app:\n  \
KSP_OPERATOR_USER=myuser ksp setup\n\n\
Setup never switches accounts with `su`: the Operator signs into their own account \
to run `ksp install` there. Verify the staged copy and stop the old Personal sweep \
job before sharing from the Protected store."
    )]
    Migrate {
        /// Existing Personal store root (for example /Users/myuser/.keyspout).
        #[arg(long)]
        from: PathBuf,
        /// Fresh Protected directory to stage into (for example /Users/keyspout/.keyspout).
        #[arg(long)]
        into: PathBuf,
    },
    /// Configure this account, write the saved configuration, and run setup for the detected mode.
    ///
    /// Detects Personal mode, the Keyspout app role or the Operator role from the
    /// OS account and the Protected binding, shows the actions and asks for
    /// confirmation before changing anything. There is one OS-level `ksp`
    /// binary (Homebrew's default or `/usr/local/bin/ksp`), shared by both
    /// accounts and never copied by install. The command writes
    /// `$KSP_HOME/config.json` with the Operator account and install choices,
    /// and runs setup when the mode is not set up yet. Pass `--yes` in a script
    /// to skip the prompt.
    Install {
        /// Name of the first agent (default: cursor, or the saved configuration).
        #[arg(long)]
        agent: Option<String>,
        /// How often the sweep is declared to run, in seconds (default: 3600, or the saved configuration).
        #[arg(long)]
        interval_secs: Option<u64>,
        /// Do not write a system sweep job (launchd on macOS).
        #[arg(long)]
        no_scheduler: bool,
        /// Enable or repair the Protected owner's sweep job, overriding a saved opt-out.
        #[arg(long, conflicts_with = "no_scheduler")]
        scheduler: bool,
        /// Operator account for Protected mode; saved in the configuration.
        #[arg(long)]
        operator: Option<String>,
        /// Skip the detected-mode confirmation prompt (for scripts).
        #[arg(long)]
        yes: bool,
        /// Confirm the displayed action with the exact phrase.
        #[arg(long)]
        confirm: Option<String>,
        /// Force the mode instead of detecting it.
        #[arg(long, value_enum)]
        mode: Option<install::ModeChoice>,
    },
    /// First run: create your vault, the first agent, and the sweeper.
    ///
    /// Runs in Personal mode as the Operator, or in Protected mode as the
    /// Keyspout app (keyspout). When a vault already exists, setup offers to
    /// back it up and delete it; run `ksp setup` again for a fresh vault.
    Setup {
        /// Name of the first agent (default: cursor, or the saved configuration).
        #[arg(long)]
        agent: Option<String>,
        /// How often the sweep is declared to run, in seconds (default: 3600, or the saved configuration).
        #[arg(long)]
        interval_secs: Option<u64>,
        /// Do not write a system sweep job (launchd on macOS).
        #[arg(long)]
        no_scheduler: bool,
        /// Back up and delete an existing vault, then stop without
        /// reinstalling. Run `ksp setup` again for a fresh vault.
        #[arg(long)]
        reset: bool,
        /// Confirm reset for a script without an interactive prompt.
        #[arg(long)]
        yes: bool,
        /// Confirm reset with the exact phrase `reset` instead of `--yes`.
        #[arg(long)]
        confirm: Option<String>,
    },
    /// Store, read, list and remove secrets in your vault.
    Secret {
        #[command(subcommand)]
        cmd: SecretCmd,
    },
    /// Import every NAME=value line of a .env file into your vault.
    Import {
        /// The .env file to read.
        file: Option<PathBuf>,
        /// Read from another manager instead: `bitwarden`.
        #[arg(long)]
        from: Option<String>,
        /// Read .env bytes from stdin instead of a path.
        #[arg(long)]
        stdin: bool,
        /// Parse and list names without writing anything.
        #[arg(long)]
        preview: bool,
        /// Require the reviewed JSON array of names on stdin before writing a path.
        #[arg(long, requires = "file", conflicts_with_all = ["stdin", "from", "preview"])]
        reviewed: bool,
        /// Teams are not in this release.
        #[arg(long)]
        team: Option<String>,
    },
    /// Add, list and remove agents.
    Agent {
        #[command(subcommand)]
        cmd: AgentCmd,
    },
    /// Share one secret with one agent for a time.
    Share {
        /// The secret name.
        name: String,
        /// The agent to share with.
        #[arg(long)]
        with: String,
        /// How long the share lasts: 90s, 30m, 1h or 2d.
        #[arg(long = "for", default_value = "1h")]
        duration: String,
        /// How many times the agent may run with it.
        #[arg(long, default_value_t = 1)]
        uses: u32,
        /// Where to write the token; default is the store's shares directory.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Teams are not in this release.
        #[arg(long)]
        team: Option<String>,
    },
    /// End a share before its time: remove its token file.
    Revoke {
        /// The token file.
        path: PathBuf,
        /// Refuse a token replaced since review.
        #[arg(long)]
        expected_ephemeral: Option<String>,
    },
    /// Run a command with a shared secret in its environment.
    Run {
        /// The token file.
        #[arg(long)]
        token: PathBuf,
        /// The agent whose key opens it; found by its public key when omitted.
        #[arg(long)]
        agent: Option<String>,
        /// The command and its arguments, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// List and inspect Personal share tokens without opening their values.
    Token {
        #[command(subcommand)]
        cmd: TokenCmd,
    },
    /// List public secret names and enrolled agent public fingerprints.
    #[command(name = "share-catalog", hide = true)]
    ShareCatalog,
    /// Create a signed Share Request for one named secret (Protected mode).
    #[command(name = "share-request", hide = true)]
    ShareRequest {
        /// The secret name.
        name: String,
        /// The agent requesting the secret.
        #[arg(long)]
        agent: String,
        /// Requested share lifetime: 90s, 30m, 1h or 2d.
        #[arg(long = "for", default_value = "1h")]
        duration: String,
        /// Requested number of uses.
        #[arg(long, default_value_t = 1)]
        uses: u32,
    },
    /// List pending signed Share Requests as the Keyspout app.
    #[command(name = "share-requests", hide = true)]
    ShareRequests,
    /// Pin and display one Share Request with its exact Record as the Keyspout app.
    #[command(name = "share-review", hide = true)]
    ShareReview { request_id: String },
    /// Approve a pinned Share Request and issue the sealed token as the Keyspout app.
    #[command(name = "share-approve", hide = true)]
    ShareApprove { request_id: String },
    /// Deny a pinned Share Request and sign the denial as the Keyspout app.
    #[command(name = "share-deny", hide = true)]
    ShareDeny { request_id: String },
    /// Poll for an approved decision and sealed token as the Operator.
    #[command(name = "share-status", hide = true)]
    ShareStatus {
        request_id: String,
        #[arg(long)]
        agent: String,
    },
    /// Verify and copy an approved token into the agent private directory.
    #[command(name = "share-fetch", hide = true)]
    ShareFetch {
        request_id: String,
        #[arg(long)]
        agent: String,
    },
    /// List this Operator account's own signed requests and verified statuses.
    #[command(name = "share-requests-own", hide = true)]
    ShareRequestsOwn {
        /// Restrict the list to one local agent.
        #[arg(long)]
        agent: Option<String>,
    },
    /// Join, list, inspect and leave teams (not in this release).
    Team {
        #[command(subcommand)]
        cmd: TeamCmd,
    },
    /// Show this store: its path, agents, sweep and proof.
    Status,
    /// Run one sweep now and record its proof.
    Sweep,
    /// Open the local web interface.
    Ui {
        /// Port to listen on; 0 chooses a free one.
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Do not open the browser.
        #[arg(long)]
        no_browser: bool,
        /// Serve one account-bound desktop session on inherited pipes.
        #[arg(long, hide = true)]
        desktop: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum SecretCmd {
    /// Store a new version. The value is read from stdin.
    Set {
        /// The secret name.
        name: String,
    },
    /// Print a secret's latest value.
    Get {
        /// The secret name.
        name: String,
    },
    /// List secret names and versions; never values.
    List {
        /// Include all scopes (teams are not in this release).
        #[arg(long)]
        all: bool,
    },
    /// Remove a secret and every version of it.
    Rm {
        /// The secret name.
        name: String,
    },
}

#[derive(Subcommand)]
pub enum AgentCmd {
    /// Move a legacy Personal key into its private directory.
    MigrateKey { name: String },
    /// Create an agent's key pair.
    Add {
        /// The agent name.
        name: String,
    },
    /// Operator: generate agent-held keys and publish a public enrollment request.
    Enroll {
        /// The agent name.
        name: String,
    },
    /// Keyspout: enroll the public keys from the Operator's enrollment request.
    Approve {
        /// The agent name.
        name: String,
        /// Refuse if the public request changed after review.
        #[arg(long)]
        reviewed: Option<String>,
    },
    /// Keyspout: list public enrollment requests that need review.
    Pending,
    /// List agents.
    List,
    /// Remove an agent's key pair.
    Rm {
        /// The agent name.
        name: String,
    },
}

#[derive(Subcommand)]
pub enum TokenCmd {
    /// List token metadata in the store's shares directory.
    List,
    /// Show one token's metadata without opening its value.
    Inspect {
        /// Token file or exact share filename stem.
        #[arg(value_name = "NAME_OR_PATH")]
        path: PathBuf,
    },
}

#[derive(Subcommand)]
pub enum TeamCmd {
    /// Join a team by name.
    Join { name: String },
    /// List your teams.
    List,
    /// List a team's members.
    Members { name: String },
    /// Leave a team.
    Leave { name: String },
}

/// Rewrite the documented `ksp share <subcommand>` forms to the hidden clap
/// variants so the direct `ksp share NAME --with AGENT` syntax keeps its own
/// positional parsing and help.
pub fn normalize_args(mut args: Vec<String>) -> Vec<String> {
    const SUBS: [&str; 9] = [
        "catalog",
        "request",
        "requests",
        "requests-own",
        "review",
        "approve",
        "deny",
        "status",
        "fetch",
    ];
    // The global --json flag is accepted before or after `share`; skip it so
    // the documented `ksp [--json] share catalog` forms reach the rewrite.
    let mut idx = 1;
    while args.get(idx).is_some_and(|a| a == "--json") {
        idx += 1;
    }
    if args.get(idx).is_some_and(|a| a == "share") {
        let mut sub_idx = idx + 1;
        while args.get(sub_idx).is_some_and(|a| a == "--json") {
            sub_idx += 1;
        }
        let has_with = args
            .iter()
            .any(|a| a == "--with" || a.starts_with("--with="));
        if let Some(sub) = args.get(sub_idx).cloned()
            && SUBS.contains(&sub.as_str())
            && !has_with
        {
            args.remove(sub_idx);
            args.remove(idx);
            args.insert(idx, format!("share-{sub}"));
        }
    }
    args
}

pub fn run(args: Cli) -> Result<i32, KspError> {
    let Cli { json, cmd } = args;
    if let Cmd::Reset { confirm, .. } = &cmd {
        return setup::reinstall_personal(confirm.as_deref(), json);
    }
    if let Cmd::Install {
        agent,
        interval_secs,
        no_scheduler,
        scheduler,
        operator,
        yes,
        confirm,
        mode,
    } = &cmd
    {
        return install::run(install::InstallArgs {
            agent: agent.clone(),
            interval_secs: *interval_secs,
            no_scheduler: *no_scheduler,
            scheduler: *scheduler,
            operator: operator.clone(),
            yes: *yes,
            confirm: confirm.clone(),
            mode: *mode,
            json,
        });
    }
    if let Cmd::Setup {
        agent,
        interval_secs,
        no_scheduler,
        reset,
        yes,
        confirm,
    } = &cmd
    {
        return setup::dispatch(
            agent.as_deref(),
            *interval_secs,
            *no_scheduler,
            *reset,
            *yes,
            confirm.as_deref(),
            json,
        );
    }
    if let Cmd::Import {
        file,
        from,
        stdin,
        preview,
        reviewed: _,
        team,
    } = &cmd
        && *preview
    {
        ops::refuse_team(team)?;
        return import::preview(file.as_deref(), *stdin, from.as_deref(), json);
    }
    if let Some(discovery) = protected::discover()? {
        return protected_cmd::run(discovery, cmd, json);
    }
    if let Cmd::Migrate { from, into } = cmd {
        return protected_cmd::standalone_migrate(&from, &into, json);
    }
    match cmd {
        Cmd::Reset { .. } | Cmd::Install { .. } => unreachable!("install is dispatched before discovery"),
        Cmd::Setup { .. } => unreachable!("setup is dispatched before discovery"),
        Cmd::Secret { cmd } => secret_cmd(cmd, json),
        Cmd::Import {
            file,
            from,
            stdin,
            team,
            preview: _,
            reviewed,
        } => {
            let store = ops::store()?;
            ops::refuse_team(&team)?;
            import::run(&store, file.as_deref(), from.as_deref(), stdin, reviewed, json)
        }
        Cmd::Token { cmd } => token_cmd(cmd, json),
        Cmd::Agent { cmd } => agent_cmd(cmd, json),
        Cmd::Share {
            name,
            with,
            duration,
            uses,
            out,
            team,
        } => {
            let store = ops::store()?;
            ops::refuse_team(&team)?;
            let secs = share::parse_duration(&duration)?;
            share::share(&store, &name, &with, secs, uses, out, json)
        }
        Cmd::Revoke { path, expected_ephemeral } => share::revoke(&path, expected_ephemeral.as_deref(), json),
        Cmd::Run {
            token,
            agent,
            command,
        } => {
            let store = ops::store()?;
            share::run(&store, &token, agent.as_deref(), &command)
        }
        Cmd::Team { cmd } => team::run(cmd),
        Cmd::Status => status(json),
        Cmd::Sweep => {
            let store = ops::store()?;
            let proof = share::sweep(&store, ops::now())?;
            if json {
                ops::emit(true, serde_json::to_value(&proof).unwrap_or_default());
            } else {
                println!(
                    "Sweep ran and removed {} expired token file(s).",
                    proof.removed.len()
                );
            }
            Ok(0)
        }
        Cmd::Ui { port, no_browser, desktop } => {
            if desktop.is_some() {
                return Err(KspError::Io("desktop requires a Protected account".into()));
            }
            let store = ops::store()?;
            ui::run(&store, port, json, no_browser)
        }
        Cmd::ShareCatalog
        | Cmd::ShareRequest { .. }
        | Cmd::ShareRequests
        | Cmd::ShareRequestsOwn { .. }
        | Cmd::ShareReview { .. }
        | Cmd::ShareApprove { .. }
        | Cmd::ShareDeny { .. }
        | Cmd::ShareStatus { .. }
        | Cmd::ShareFetch { .. } => Err(KspError::Usage(
            "Protected CLI sharing commands are available only on a machine bound to Protected mode"
                .into(),
        )),
        Cmd::Backup { .. } | Cmd::Restore { .. } | Cmd::Migrate { .. } => Err(KspError::Usage(
            "backup, restore and migration commands apply to a Protected mode store".into(),
        )),
    }
}

fn secret_cmd(cmd: SecretCmd, json: bool) -> Result<i32, KspError> {
    let store = ops::store()?;
    secret_cmd_with_store(&store, cmd, json, false)
}

fn token_cmd(cmd: TokenCmd, json: bool) -> Result<i32, KspError> {
    let store = ops::store()?;
    match cmd {
        TokenCmd::List => share::list_tokens(&store, json),
        TokenCmd::Inspect { path } => share::inspect_token(&store, &path, json),
    }
}

/// Execute a secret operation against a store already selected by the mode
/// router. Protected mode passes its validated protected store; Personal
/// passes the Personal store.
pub fn secret_cmd_with_store(
    store: &Store,
    cmd: SecretCmd,
    json: bool,
    protected_mode: bool,
) -> Result<i32, KspError> {
    match cmd {
        SecretCmd::Set { name } => {
            let mut value = String::new();
            std::io::stdin()
                .read_to_string(&mut value)
                .map_err(|e| KspError::Io(format!("could not read the value from stdin: {e}")))?;
            while value.ends_with(['\n', '\r']) {
                value.pop();
            }
            let password = ops::password()?;
            let vault = ops::unlock(store, &password)?;
            let version = import::put_secret(store, &vault, &name, &value, None, ops::now())?;
            if json {
                ops::emit(
                    true,
                    serde_json::json!({"ok": true, "name": name, "version": version}),
                );
            } else {
                println!("Stored '{name}' as version {version}.");
            }
            Ok(0)
        }
        SecretCmd::Get { name } => {
            let password = ops::password()?;
            let vault = ops::unlock(store, &password)?;
            let value = import::read_secret(store, &vault, &name)?;
            if json {
                ops::emit(true, serde_json::json!({"name": name, "value": value}));
            } else {
                println!("{value}");
            }
            Ok(0)
        }
        SecretCmd::List { all: _ } => {
            let password = ops::password()?;
            let vault = ops::unlock(store, &password)?;
            let list = import::list_secrets(store, &vault)?;
            if json {
                ops::emit(
                    true,
                    serde_json::json!({"scope": if protected_mode { "protected" } else { "personal" }, "secrets": list}),
                );
            } else if list.is_empty() {
                println!("No secrets yet. Import some with: ksp import ./path/to/.env");
            } else {
                println!(
                    "{:<32} {:>8} {:>4}  {:<20} source",
                    "NAME", "VERSION", "VERS", "UPDATED"
                );
                for s in list {
                    println!(
                        "{:<32} {:>8} {:>4}  {:<20} {}",
                        s.name,
                        s.latest_version,
                        s.versions,
                        s.created_at,
                        s.source.unwrap_or_default()
                    );
                }
            }
            Ok(0)
        }
        SecretCmd::Rm { name } => {
            let password = ops::password()?;
            let vault = ops::unlock(store, &password)?;
            let removed = import::remove_secret(store, &vault, &name)?;
            if json {
                ops::emit(
                    true,
                    serde_json::json!({"ok": true, "name": name, "versions_removed": removed}),
                );
            } else {
                println!("Removed '{name}' ({removed} version(s)).");
            }
            Ok(0)
        }
    }
}

fn agent_cmd(cmd: AgentCmd, json: bool) -> Result<i32, KspError> {
    let store = ops::store()?;
    match cmd {
        AgentCmd::MigrateKey { name } => {
            let path = store.migrate_agent(&name)?;
            if json {
                ops::emit(true, serde_json::json!({"ok":true,"path":path}));
            } else {
                println!("Agent key at {}", path.display());
            }
            Ok(0)
        }
        AgentCmd::Add { name } => {
            let _lock = store.lock()?;
            let (file, _agent) = keyspout_core::agent::create(&name, ops::now())
                .map_err(|e| KspError::Usage(e.to_string()))?;
            let path = store.write_agent(&file)?;
            if json {
                ops::emit(
                    true,
                    serde_json::json!({"ok": true, "name": name, "public": file.public, "path": path}),
                );
            } else {
                println!("Added agent '{name}'.");
                println!("Public key: {}", file.public);
            }
            Ok(0)
        }
        AgentCmd::List => {
            let agents = store.list_agents()?;
            if json {
                ops::emit(true, serde_json::json!({"agents": agents}));
            } else if agents.is_empty() {
                println!("No agents yet. Add one with: ksp agent add <name>");
            } else {
                println!("{:<24} PUBLIC KEY", "NAME");
                for a in agents {
                    println!("{:<24} {}", a.name, a.public);
                }
            }
            Ok(0)
        }
        AgentCmd::Rm { name } => {
            let _lock = store.lock()?;
            store.remove_agent(&name)?;
            if json {
                ops::emit(true, serde_json::json!({"ok": true, "removed": name}));
            } else {
                println!("Removed agent '{name}'. Shares already written to its key keep working.");
            }
            Ok(0)
        }
        AgentCmd::Enroll { .. } | AgentCmd::Pending | AgentCmd::Approve { .. } => Err(
            KspError::Usage("agent enrollment commands apply to Protected mode only".into()),
        ),
    }
}

fn status(json: bool) -> Result<i32, KspError> {
    let store = ops::store()?;
    let vault_file = store.read_vault()?;
    let agents = store.list_agents()?;
    let schedule = store.read_schedule()?;
    let proof = store.read_proof()?;
    // Sealed names need the key to count, so a locked store reports `null`.
    let secrets: Option<usize> = match ops::optional_password()? {
        Some(password) => {
            let vault = ops::unlock(&store, &password)?;
            Some(import::list_secrets(&store, &vault)?.len())
        }
        None => None,
    };
    if json {
        ops::emit(
            true,
            serde_json::json!({
                "home": store.root(),
                "vault_id": vault_file.id,
                "unlocked": secrets.is_some(),
                "secrets": secrets,
                "agents": agents.iter().map(|a| &a.name).collect::<Vec<_>>(),
                "sweep_interval_secs": schedule.as_ref().map(|s| s.interval_secs),
                "sweep_ran_at": proof.as_ref().map(|p| p.ran_at),
                "mode": "personal",
            }),
        );
    } else {
        println!("Home:     {}", store.root().display());
        println!("Vault:    {} (personal)", vault_file.id);
        match secrets {
            Some(n) => println!("Secrets:  {n}"),
            None => println!("Secrets:  locked (unlock to count)"),
        }
        println!(
            "Agents:   {}",
            if agents.is_empty() {
                "none".to_string()
            } else {
                agents
                    .iter()
                    .map(|a| a.name.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        );
        match (&schedule, &proof) {
            (Some(s), Some(p)) => println!(
                "Sweeper:  every {}s; last ran {}s ago",
                s.interval_secs,
                ops::now().saturating_sub(p.ran_at)
            ),
            _ => println!("Sweeper:  not armed; run `ksp setup`"),
        }
        println!("Mode:     personal (keys alone separate an agent from you)");
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::normalize_args;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| v.to_string()).collect()
    }

    #[test]
    fn share_subcommands_rewrite_with_global_json_before_or_after() {
        for (input, subcommand) in [
            (
                args(&["ksp", "--json", "share", "catalog"]),
                "share-catalog",
            ),
            (
                args(&["ksp", "share", "--json", "catalog"]),
                "share-catalog",
            ),
            (
                args(&["ksp", "--json", "share", "requests-own"]),
                "share-requests-own",
            ),
            (
                args(&["ksp", "--json", "share", "requests-own", "--agent", "build"]),
                "share-requests-own",
            ),
        ] {
            let out = normalize_args(input);
            assert!(out.iter().any(|a| a == subcommand), "{out:?}");
            assert!(out.iter().any(|a| a == "--json"), "{out:?}");
            assert!(!out.iter().any(|a| a == "share"), "{out:?}");
        }
    }

    #[test]
    fn direct_share_with_is_not_rewritten() {
        let out = normalize_args(args(&[
            "ksp",
            "--json",
            "share",
            "DATABASE_URL",
            "--with",
            "agent",
        ]));
        assert_eq!(
            out,
            args(&["ksp", "--json", "share", "DATABASE_URL", "--with", "agent"])
        );
    }

    #[test]
    fn share_subcommand_with_with_is_left_for_clap() {
        let out = normalize_args(args(&["ksp", "share", "catalog", "--with", "agent"]));
        assert_eq!(out, args(&["ksp", "share", "catalog", "--with", "agent"]));
    }
}
