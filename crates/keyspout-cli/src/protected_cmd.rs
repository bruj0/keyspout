//! Policy dispatch for a machine bound to Protected mode. Personal mode
//! never calls this module. The Operator signs in as its own account and uses
//! the signed-file sharing workflow; the Keyspout app owns the vault and
//! decides requests. There is no resident daemon or cross-account endpoint;
//! each account may start its own foreground role UI (ADR 0031).

use keyspout_store::Store;

use crate::cli::{AgentCmd, Cmd};
use crate::ops::{self, KspError, now};
use crate::{config, import, protected, share_approval, share_request, team, ui};

pub fn run(discovery: protected::Discovery, cmd: Cmd, json: bool) -> Result<i32, KspError> {
    // The public catalog of secret names and agent fingerprints is readable
    // by any local account through the plaintext index ACLs.
    if matches!(cmd, Cmd::ShareCatalog) {
        return share_request::catalog(&discovery, json);
    }
    if matches!(cmd, Cmd::Token { .. }) {
        return Err(KspError::Usage(
            "token list and token inspect apply to Personal mode; Protected mode uses `ksp share requests` and the signed-file workflow"
                .into(),
        ));
    }
    if discovery.is_keyspout() {
        run_keyspout(discovery, cmd, json)
    } else if discovery.is_operator() {
        run_operator(discovery, cmd, json)
    } else {
        Err(KspError::Usage(
            "this account is neither the Keyspout app account nor the Operator account for this Protected store"
                .into(),
        ))
    }
}

/// Stage a Personal store into a fresh Protected directory on a machine
/// that does not yet have a published Protected binding. The Keyspout app
/// runs this before cutover; the Personal source is preserved and the
/// binding is not published here.
pub fn standalone_migrate(
    from: &std::path::Path,
    into: &std::path::Path,
    json: bool,
) -> Result<i32, KspError> {
    if from.as_os_str().is_empty() || into.as_os_str().is_empty() {
        return Err(KspError::Usage(
            "migration needs both a Personal source and a fresh Protected directory".into(),
        ));
    }
    let owner = protected::lookup_account("keyspout")?;
    if protected::current_uid() != owner.uid {
        return Err(KspError::Usage(
            "migration must write the Protected store as the Keyspout app (keyspout)".into(),
        ));
    }
    let root = protected::store_root_for(&owner);
    let user_name = std::env::var("KSP_OPERATOR_USER")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| config::operator_user(&root).ok().flatten())
        .or_else(|| {
            if protected::test_build() {
                ["myuser", "operator", "tester"]
                    .into_iter()
                    .find(|name| {
                        protected::lookup_account(name)
                            .map(|a| a.uid != owner.uid && a.uid != 0)
                            .unwrap_or(false)
                    })
                    .map(str::to_string)
            } else {
                None
            }
        })
        .ok_or_else(|| {
            KspError::Usage(
                "migration needs the Operator account name; set KSP_OPERATOR_USER".into(),
            )
        })?;
    let user = protected::lookup_account(&user_name)?;
    if user.uid == owner.uid || user.uid == 0 {
        return Err(KspError::Usage(
            "the Operator for Protected mode must be a distinct non-root account".into(),
        ));
    }
    let password = ops::password()?;
    let source = Store::at(from);
    let target = Store::protected_at(into, owner.uid, user.uid);
    let vault_id =
        protected::stage_migrated_copy(&source, &target, &password, owner.uid, user.uid)?;
    if json {
        ops::emit(
            true,
            serde_json::json!({
                "ok": true,
                "vault_id": vault_id,
                "staged_into": into,
                "staged": true,
                "source_preserved": true,
                "cutover_complete": false,
                "binding_published": false,
                "next": "verify the staged copy and stop the old Personal sweep job, then run `ksp setup` as the Keyspout app with KSP_OPERATOR_USER set to the Operator account, then re-enroll agents and share again; rotate credentials if earlier copies may exist"
            }),
        );
    } else {
        println!("Staged Personal vault {vault_id} into {}", into.display());
        println!(
            "The Personal copy is preserved and no binding was published; cutover is incomplete. Verify the staged copy and stop the old Personal sweep job, then run `ksp setup` as the Keyspout app with KSP_OPERATOR_USER set to the Operator account. Then re-enroll agents and share again. Rotate credentials if earlier copies may exist."
        );
    }
    Ok(0)
}

fn run_operator(discovery: protected::Discovery, cmd: Cmd, json: bool) -> Result<i32, KspError> {
    match cmd {
        Cmd::ShareCatalog => share_request::catalog(&discovery, json),
        Cmd::Status => {
            let home = share_request::operator_home(&discovery)?;
            let config_root = ops::personal_home().unwrap_or_else(|_| home.join(".keyspout"));
            let saved = config::load(&config_root).ok().flatten();
            if json {
                ops::emit(
                    true,
                    serde_json::json!({
                        "ok": true,
                        "mode": "protected",
                        "role": "operator",
                        "account": discovery.binding.operator_account,
                        "operator_account": discovery.binding.operator_account,
                        "keyspout_account": discovery.binding.keyspout_account,
                        "vault_id": discovery.binding.vault_id,
                        "binding_version": discovery.binding.version,
                        "home": home,
                        "trusted_binary": discovery.binding.trusted_binary,
                        "installed_bin": saved.as_ref().and_then(|c| c.installed_bin.clone()),
                        "config": config::config_path(&config_root),
                        "configured": saved.is_some(),
                        "next": "enroll an agent, create a signed share request, and let the Keyspout app review and approve it",
                    }),
                );
            } else {
                println!("{}", protected::operator_status(&discovery));
            }
            Ok(0)
        }
        Cmd::Ui { port, no_browser, desktop } => ui::run_protected(
            discovery,
            ui::UiRole::ProtectedOperator,
            port,
            json,
            no_browser,
            desktop,
        ),
        Cmd::Run {
            token,
            agent,
            command,
        } => {
            let looks_local =
                token.exists() || token.is_dir() || token.to_string_lossy().contains('/');
            if let Some(agent_name) = agent.as_deref()
                && looks_local
            {
                return share_request::run_local(&discovery, &token, agent_name, &command);
            }
            Err(KspError::Usage(
                "Protected mode uses signed-file delivery: `ksp run --token ~/.keyspout-agents/<agent>/requests/<request-id>/token.ksp --agent <agent> -- <command...>`"
                    .into(),
            ))
        }
        Cmd::ShareRequest {
            name,
            agent,
            duration,
            uses,
        } => share_request::request(&discovery, &name, &agent, &duration, uses, json),
        Cmd::ShareStatus { request_id, agent } => {
            share_request::status(&discovery, &request_id, &agent, json)
        }
        Cmd::ShareFetch { request_id, agent } => {
            share_request::fetch(&discovery, &request_id, &agent, json)
        }
        Cmd::ShareRequestsOwn { agent } => {
            share_request::list_own_requests(&discovery, agent.as_deref(), json)
        }
        Cmd::Agent {
            cmd: AgentCmd::Enroll { name },
        } => share_request::enroll_operator(&discovery, &name, json),
        Cmd::Agent {
            cmd: AgentCmd::List,
        } => share_request::list_operator_agents(&discovery, json),
        Cmd::Agent { .. } => Err(protected::operator_policy_refusal(
            "approve or remove agents here",
        )),
        Cmd::ShareRequests
        | Cmd::ShareReview { .. }
        | Cmd::ShareApprove { .. }
        | Cmd::ShareDeny { .. } => Err(protected::operator_policy_refusal(
            "review, approve or deny a share request",
        )),
        Cmd::Share { .. } | Cmd::Revoke { .. } => Err(KspError::Usage(
            "Protected mode no longer supports direct token shares or `ksp revoke`; create a signed request with `ksp share request NAME --agent AGENT` and fetch its token".into(),
        )),
        Cmd::Team { cmd } => team::run(cmd),
        Cmd::Setup { .. } => Err(KspError::Usage(
            "Protected setup runs as the Keyspout app (keyspout); sign in as that account to run setup. In this Operator account run `ksp install` instead."
                .into(),
        )),
        other => Err(protected::operator_policy_refusal(&command_label(&other))),
    }
}

fn command_label(cmd: &Cmd) -> String {
    match cmd {
        Cmd::Setup { .. } => "run setup".into(),
        Cmd::Secret { .. } => "read or write secrets".into(),
        Cmd::Import { .. } => "import secrets".into(),
        Cmd::Agent { .. } => "manage agents".into(),
        Cmd::Share { .. } => "create a direct share instead of a signed request".into(),
        Cmd::Revoke { .. } => "revoke a direct share".into(),
        Cmd::Sweep => "run the protected sweep".into(),
        Cmd::Backup { .. } => "back up the protected store".into(),
        Cmd::Restore { .. } => "restore the protected store".into(),
        Cmd::Migrate { .. } => "migrate a Personal store".into(),
        Cmd::Install { .. } => "install this account".into(),
        Cmd::ShareCatalog => "read the catalog".into(),
        Cmd::ShareRequest { .. } => "request a signed share".into(),
        Cmd::ShareRequests => "list share requests here".into(),
        Cmd::ShareRequestsOwn { .. } => "list own requests here".into(),
        Cmd::ShareReview { .. } => "review a share request here".into(),
        Cmd::ShareApprove { .. } => "approve a share request here".into(),
        Cmd::ShareDeny { .. } => "deny a share request here".into(),
        Cmd::ShareStatus { .. } => "poll a share request here".into(),
        Cmd::ShareFetch { .. } => "fetch a token here".into(),
        Cmd::Token { .. } => "list or inspect tokens here".into(),
        _ => "perform this operation".into(),
    }
}

fn run_keyspout(discovery: protected::Discovery, cmd: Cmd, json: bool) -> Result<i32, KspError> {
    match cmd {
        Cmd::Reset { .. } => Err(KspError::Usage("reset --reinstall requires Personal mode".into())),
        Cmd::ShareCatalog => share_request::catalog(&discovery, json),
        Cmd::Setup { .. } => Err(KspError::Usage(
            "the protected store is already set up; run `ksp status` to see it, or `ksp setup --reset` to back it up and start fresh"
                .into(),
        )),
        Cmd::Install { .. } => Err(KspError::Usage(
            "install is dispatched before Protected discovery; run `ksp install` from the top level"
                .into(),
        )),
        Cmd::Status => status_keyspout(&discovery, json),
        Cmd::Secret { cmd } => {
            validate_before_command(&discovery)?;
            let store = discovery.validate_for_keyspout()?;
            let _lock = store.lock()?;
            crate::cli::secret_cmd_with_store(&store, cmd, json, true)
        }
        Cmd::Import {
            file,
            from,
            stdin,
            preview: _,
            reviewed,
            team: t,
        } => {
            validate_before_command(&discovery)?;
            ops::refuse_team(&t)?;

            if stdin && file.is_some() {
                return Err(KspError::Usage(
                    "give either a .env path or --stdin, not both".into(),
                ));
            }
            let bw_program = if from.as_deref() == Some("bitwarden") {
                Some(protected::trusted_bw_program(&discovery)?)
            } else {
                None
            };
            let store = discovery.validate_for_keyspout()?;
            let _lock = store.lock()?;
            import::run_protected(
                &store,
                file.as_deref(),
                from.as_deref(),
                json,
                bw_program.as_deref(),
                reviewed,
            )
        }
        Cmd::Agent { cmd } => agent_keyspout(&discovery, cmd, json),
        Cmd::ShareRequests => share_approval::list_requests(&discovery, json),
        Cmd::ShareReview { request_id } => share_approval::review(&discovery, &request_id, json),
        Cmd::ShareApprove { request_id } => share_approval::approve(&discovery, &request_id, json),
        Cmd::ShareDeny { request_id } => share_approval::deny(&discovery, &request_id, json),
        Cmd::ShareRequest { .. }
        | Cmd::ShareRequestsOwn { .. }
        | Cmd::ShareStatus { .. }
        | Cmd::ShareFetch { .. } => Err(protected::operator_policy_refusal(
            "create, poll or fetch a share request",
        )),
        Cmd::Share { .. } => Err(KspError::Usage(
            "Protected mode no longer supports `ksp share NAME --with AGENT`; the Keyspout app reviews signed requests with `ksp share requests`, `ksp share review`, `ksp share approve` and `ksp share deny`".into(),
        )),
        Cmd::Revoke { .. } => Err(KspError::Usage(
            "Protected mode no longer stores token files to revoke; signed tokens expire on their own and remaining requests can be denied before approval".into(),
        )),
        Cmd::Run { .. } => Err(KspError::Usage(
            "the Keyspout app approves signed requests and never executes the requested command; the Operator runs `ksp run --token <private-token-path> --agent <agent> -- <command...>`".into(),
        )),
        Cmd::Team { cmd } => team::run(cmd),
        Cmd::Sweep => {
            validate_before_command(&discovery)?;
            let store = discovery.validate_for_keyspout()?;
            let proof = protected::protected_sweep(&store, now())?;
            if json {
                ops::emit(true, serde_json::to_value(&proof).unwrap_or_default());
            } else {
                println!(
                    "Protected sweep completed and removed {} expired CLI review artifact(s).",
                    proof.removed.len()
                );
            }
            Ok(0)
        }
        Cmd::Ui { port, no_browser, desktop } => ui::run_protected(
            discovery,
            ui::UiRole::ProtectedKeyspout,
            port,
            json,
            no_browser,
            desktop,
        ),
        Cmd::Backup { out } => {
            validate_before_command(&discovery)?;
            if out.as_os_str().is_empty() {
                return Err(KspError::Usage(
                    "backup needs an output file path".into(),
                ));
            }
            let store = discovery.validate_for_keyspout()?;
            let password = ops::password()?;
            let _lock = store.lock()?;
            protected::backup(&store, &out, &password, now())?;
            if json {
                ops::emit(
                    true,
                    serde_json::json!({"ok": true, "backup": out, "vault_id": discovery.binding.vault_id}),
                );
            } else {
                println!("Protected backup written to {}", out.display());
            }
            Ok(0)
        }
        Cmd::Restore { archive, into } => {
            validate_before_command(&discovery)?;
            let into = into.ok_or_else(|| {
                KspError::Usage(
                    "restore writes a fresh private directory; pass --into <fresh-directory> so nothing live is replaced"
                        .into(),
                )
            })?;
            if into.as_os_str().is_empty() {
                return Err(KspError::Usage(
                    "restore needs a fresh directory path".into(),
                ));
            }
            protected::validate_backup_archive(&archive)?;
            let password = ops::password()?;
            let (archive_vault_id, archive_created_at) =
                protected::inspect_backup(&archive, &password)?;
            if !json {
                println!("Archive for vault {archive_vault_id}, created at {archive_created_at}.");
            }
            if into.exists() {
                return Err(KspError::Usage(
                    "restore needs a fresh path that does not exist; nothing live is replaced"
                        .into(),
                ));
            }
            let vault_id = protected::restore_into(
                &archive,
                &password,
                &into,
                discovery.binding.keyspout_uid,
                discovery.binding.operator_uid,
                now(),
            )?;
            if json {
                ops::emit(
                    true,
                    serde_json::json!({
                        "ok": true,
                        "vault_id": vault_id,
                        "restored_into": into,
                        "staged": true,
                        "cutover_complete": false,
                        "agents": [],
                        "binding_published": false,
                        "next": "review the restored store, move it to the protected path as the Keyspout app, then run `ksp setup` as the Keyspout app with its password to re-enroll agents and reinstall cleanup"
                    }),
                );
            } else {
                println!("Restored vault {vault_id} into {}", into.display());
                println!("No agents or binding were restored. Review the restored store, move it to the protected path as the Keyspout app, then run `ksp setup` as the Keyspout app with its password to re-enroll agents and reinstall cleanup.");
            }
            Ok(0)
        }
        Cmd::Migrate { from, into } => {
            validate_before_command(&discovery)?;
            if from.as_os_str().is_empty() || into.as_os_str().is_empty() {
                return Err(KspError::Usage(
                    "migration needs both a Personal source and a fresh Protected directory".into(),
                ));
            }
            let password = ops::password()?;
            let source = Store::at(&from);
            let target = Store::protected_at(
                &into,
                discovery.binding.keyspout_uid,
                discovery.binding.operator_uid,
            );
            let vault_id = protected::stage_migrated_copy(
                &source,
                &target,
                &password,
                discovery.binding.keyspout_uid,
                discovery.binding.operator_uid,
            )?;
            if json {
                ops::emit(
                    true,
                    serde_json::json!({
                        "ok": true,
                        "vault_id": vault_id,
                        "staged_into": into,
                        "staged": true,
                        "source_preserved": true,
                        "cutover_complete": false,
                        "binding_published": false,
                        "next": "verify the staged copy and stop the old Personal sweep job; the Personal copy is preserved and cutover stays incomplete until `ksp setup` as the Keyspout app adopts the copy"
                    }),
                );
            } else {
                println!("Staged Personal vault {vault_id} into {}", into.display());
                println!("The Personal copy is preserved; cutover is incomplete and no binding was published. Verify the staged copy and stop the old Personal sweep job, then run `ksp setup` as the Keyspout app to adopt it.");
            }
            Ok(0)
        }
        Cmd::Token { .. } => Err(KspError::Usage(
            "token list and token inspect apply to Personal mode; Protected mode uses `ksp share requests` and the signed-file workflow"
                .into(),
        )),
    }
}

fn validate_before_command(discovery: &protected::Discovery) -> Result<(), KspError> {
    discovery.validate_for_keyspout()?;
    Ok(())
}

fn agent_keyspout(
    discovery: &protected::Discovery,
    cmd: AgentCmd,
    json: bool,
) -> Result<i32, KspError> {
    let store = discovery.validate_for_keyspout()?;
    match cmd {
        AgentCmd::List => {
            let agents = store.list_agent_enrollments()?;
            if json {
                let list: Vec<_> = agents
                    .iter()
                    .map(|a| {
                        serde_json::json!({
                            "name": a.name,
                            "recipient_key_id": a.recipient_key_id,
                            "recipient_fingerprint": a.recipient_fingerprint,
                            "request_fingerprint": a.request_fingerprint,
                        })
                    })
                    .collect();
                ops::emit(true, serde_json::json!({"agents": list}));
            } else if agents.is_empty() {
                println!("No agents enrolled yet. Review incoming enrollments with ksp agent pending.");
            } else {
                println!(
                    "{:<24} RECIPIENT KEY ID FINGERPRINT",
                    "NAME"
                );
                for a in agents {
                    println!(
                        "{:<24} {:<16} {}",
                        a.name, a.recipient_key_id, a.recipient_fingerprint
                    );
                }
            }
            Ok(0)
        }
        AgentCmd::Pending => share_request::pending_enrollments(discovery, json),
        AgentCmd::Approve { name, reviewed } => share_request::approve_enrollment(discovery, &name, reviewed.as_deref(), json),
        AgentCmd::Enroll { .. } => Err(protected::operator_policy_refusal(
            "publish an enrollment request from the Keyspout account",
        )),
        AgentCmd::MigrateKey { .. } | AgentCmd::Add { .. } => Err(KspError::Usage(
            "Protected mode no longer creates store-held agent keys with `ksp agent add`; from the Operator account run `ksp agent enroll <name>`, then approve it here with `ksp agent approve <name>`".into(),
        )),
        AgentCmd::Rm { name } => {
            if store.read_agent_enrollment(&name)?.is_none() {
                return Err(KspError::Usage(format!(
                    "no enrolled agent named '{name}'"
                )));
            }
            store.remove_agent_enrollment(&name)?;
            if json {
                ops::emit(
                    true,
                    serde_json::json!({"ok": true, "removed": name}),
                );
            } else {
                println!("Removed public enrollment for agent '{name}'.");
                println!(
                    "Previously approved or fetched tokens remain valid until their own expiry; rotate the upstream credential if needed."
                );
            }
            Ok(0)
        }
    }
}

fn status_keyspout(discovery: &protected::Discovery, json: bool) -> Result<i32, KspError> {
    let store = discovery.validate_for_keyspout()?;
    let vault_file = store.read_vault()?;
    let schedule = store.read_schedule()?;
    let proof = store.read_proof()?;
    let agents = store.list_agent_enrollments()?;
    let staged = protected::staged_migration(&store)?;
    if json {
        ops::emit(
            true,
            serde_json::json!({
                "ok": true,
                "mode": "protected",
                "keyspout_account": discovery.binding.keyspout_account,
                "keyspout_uid": discovery.binding.keyspout_uid,
                "operator_account": discovery.binding.operator_account,
                "operator_uid": discovery.binding.operator_uid,
                "vault_id": vault_file.id,
                "locked": true,
                "secrets": null,
                "agents": agents.iter().map(|a| &a.name).collect::<Vec<_>>(),
                "sweep_interval_secs": schedule.as_ref().map(|s| s.interval_secs),
                "sweep_ran_at": proof.as_ref().map(|p| p.ran_at),
                "trusted_binary": discovery.binding.trusted_binary,
                "staged_migration": staged,
                "cutover_complete": staged.is_none(),
                "next": "unlock with the vault password for secret changes; review signed share requests with `ksp share requests`",
            }),
        );
    } else {
        println!("Mode:          protected");
        println!(
            "Keyspout app:  {} (UID {})",
            discovery.binding.keyspout_account, discovery.binding.keyspout_uid
        );
        println!(
            "Operator:      {} (UID {})",
            discovery.binding.operator_account, discovery.binding.operator_uid
        );
        println!("Vault:         {}", vault_file.id);
        println!("Secrets:       locked (unlock to count)");
        println!(
            "Agents:        {}",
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
                "Sweeper:       every {}s; last ran {}s ago",
                s.interval_secs,
                now().saturating_sub(p.ran_at)
            ),
            _ => println!("Sweeper:       not armed"),
        }
        println!("Next:          review signed share requests with `ksp share requests`");
    }
    Ok(0)
}
