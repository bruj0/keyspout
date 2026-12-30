---
context_name: "Keyspout CLI"
version: "1"
created: "2026-12-18T00:00:00+00:00"
updated: "2026-12-20T00:00:00+00:00"
---

# Keyspout CLI

Crate-local vocabulary for the `ksp` binary: Protected identity policy, signed
CLI sharing, terminal review and recovery workflows. Cross-crate product
terms live in the root [CONTEXT.md](../../CONTEXT.md).

## Language

**Desktop Session**:
One role-scoped `ksp ui --desktop ROLE` process. It accepts length-prefixed
JSON over private pipes. It binds to the account role and ends on pipe closure.
_Avoid_: desktop HTTP service, desktop token
_Subsystems_: keyspout-cli
_Files_: crates/keyspout-cli/src/ui.rs, desktop/macos/Session.m, desktop/macos/Service.m
_Relates to_: Role UI, UI Invoke, UI Password Channel
_History_:
- 2026-12-30 (mac-launchers): Added the optional native apps and their shared transport.

**Recovery Picker**:
A Keyspout desktop dialog that fills a recovery path. Choosing a path grants no vault access and starts no recovery operation.
_Avoid_: archive upload
_Subsystems_: keyspout-cli
_Files_: crates/keyspout-cli/src/platform/mod.rs, crates/keyspout-cli/src/platform/imp.rs, crates/keyspout-cli/src/ui.rs, web/src/ProtectedKeyspout.tsx
_Relates to_: UI Invoke, Role UI
_History_:
- 2026-12-30 (protected-ui): Added native path selection for recovery.

**UI Password Channel**:
The inherited-descriptor (descriptor 3, marker `KSP_UI_PASSWORD_FD`) path by which the account-local UI service hands the vault password to its CLI child; the child reads and closes it at startup, and the password never enters argv, the environment, stdin, a pathname, a log or a report.
_Avoid_: password env var, password file, password flag
_Subsystems_: keyspout-cli
_Files_: crates/keyspout-cli/src/password_channel.rs, crates/keyspout-cli/src/ui.rs, crates/keyspout-cli/src/ops.rs, crates/keyspout-cli/src/share_request.rs
_Relates to_: Role UI, Protected Password Cache, Vault, Protected Mode
_History_:
- 2026-12-20 (role-ui): Term introduced for the UI password transport; direct terminal review keeps `/dev/tty`.

**Protected Password Cache**:
The zeroized in-memory vault password held by the account-local Protected Keyspout app UI service after unlock, with an absolute default lifetime of 15 minutes configurable by the Keyspout user from 0 to 1440 whole minutes (0 disables) and never persisted; lock, expiry and service exit clear it, and a valid cache authenticates an action without replacing the explicit approval or denial confirmation.
_Avoid_: saved password, password store, remember me
_Subsystems_: keyspout-cli
_Files_: crates/keyspout-cli/src/ui.rs, crates/keyspout-cli/src/config.rs, web/src/ProtectedKeyspout.tsx
_Relates to_: Role UI, UI Password Channel, Vault
_History_:
- 2026-12-20 (protected-ui-wp4): Term introduced for the configurable in-memory Keyspout password cache.

**Token Metadata**:
The non-secret view of a Personal share token returned by `ksp token list` and `ksp token inspect`: filename stem, public ephemeral key, name, matched agent public identity, expiry, uses, sidecar remaining uses and status (`active`, `spent`, `expired` or `invalid`), verified by the token's own header signature without opening the sealed value or reading private keys.
_Avoid_: token contents, token value listing
_Subsystems_: keyspout-cli
_Files_: crates/keyspout-cli/src/share.rs, crates/keyspout-core/src/token.rs
_Relates to_: Token, Agent, Sweep
_History_:
- 2026-12-20 (personal-ui-wp3): Term introduced for the Personal token read models.

**Operator Read Models**:
The Operator-only non-secret views `ksp agent list` and `ksp share requests-own [--agent NAME]`, returning local agent public keys with approved/pending/mismatch/ready state and the Operator's own signed requests with verified status, fetched token path and next action without opening the vault or reading private key material.
_Avoid_: vault listing, review queue, agent secrets
_Subsystems_: keyspout-cli
_Files_: crates/keyspout-cli/src/share_request.rs, crates/keyspout-cli/src/share_exchange.rs, crates/keyspout-cli/src/agent_key.rs
_Relates to_: Share Request, Agent Private Directory, Role UI
_History_:
- 2026-12-20 (protected-ui-wp5): Term introduced for the Operator page read models.

**Enrollment Review**:
A comparison of both public fingerprints in one Operator request against the trusted Operator account. Keyspout pins the validated public fields with the review digest. A new publication with changed fields requires another comparison.
_Avoid_: automatic enrollment, token approval
_Subsystems_: keyspout-cli
_Files_: crates/keyspout-cli/src/share_request.rs, crates/keyspout-cli/src/share_exchange.rs, crates/keyspout-cli/src/protected_cmd.rs, crates/keyspout-cli/src/ui.rs, web/src/ProtectedKeyspout.tsx
_Relates to_: Agent Enrollment, Operator Read Models
_History_:
- 2026-12-25 (protected-workflows): The pending list precedes approval.

**Typed Confirmation**:
The non-interactive confirmation phrase passed with `--confirm <phrase>` (`reset` for `setup --reset`, `yes` for `install`) so a reviewed UI dialog can approve an exact action without `--yes`; a wrong phrase refuses and changes nothing.
_Avoid_: auto-confirm, silent yes
_Subsystems_: keyspout-cli
_Files_: crates/keyspout-cli/src/setup.rs, crates/keyspout-cli/src/install.rs
_Relates to_: Full Reset Backup, Saved Configuration
_History_:
- 2026-12-20 (personal-ui-wp3): Term introduced for explicit UI confirmations.

**Share Reference**:
The unique share id issued in a signed Share Decision and carried in the sealed token header; it names one approved share without exposing a filesystem path.
_Avoid_: token path, share path
_Subsystems_: keyspout-cli
_Files_: crates/keyspout-cli/src/share_request.rs, crates/keyspout-cli/src/share_approval.rs
_Relates to_: Share, Share Decision, Token
_History_:
- 2026-12-18 (crate-context): Term introduced for the CLI crate.
- 2026-12-19 (protected-sharing): Narrowed to the signed share id carried by the decision and token.

**Protected Setup Journal**:
The non-secret resumable journal recording account_ready, vault_staged, cleanup_ready and active checkpoints so setup can resume safely or refuse a duplicate.
_Avoid_: install state, setup cache
_Subsystems_: keyspout-cli
_Files_: crates/keyspout-cli/src/setup.rs
_Relates to_: Setup, Installation Binding, Keyspout app
_History_:
- 2026-12-18 (crate-context): Term introduced for the CLI crate.

**Agent Private Directory**:
The Operator-home directory `~/.keyspout-agents/<agent>/` holding `0600` recipient and request-signing keys and fetched verified tokens, never written by keyspout.
_Avoid_: key store, agent folder
_Subsystems_: keyspout-cli
_Files_: crates/keyspout-cli/src/agent_key.rs, crates/keyspout-cli/src/share_request.rs
_Relates to_: Agent, Share Request, Cooperative Use Counter
_History_:
- 2026-12-19 (protected-sharing): Term introduced for agent-held private keys.

**Cooperative Use Counter**:
The unsealed per-agent file `~/.keyspout-agents/<agent>/counters/<share-id>.uses` that reduces accidental reuse and is explicitly best effort, not authenticated enforcement.
_Avoid_: use receipt, enforcement counter
_Subsystems_: keyspout-cli
_Files_: crates/keyspout-cli/src/share_request.rs
_Relates to_: Share, Token, Agent Private Directory
_History_:
- 2026-12-19 (protected-sharing): Term introduced to state the accepted offline limit.

**Migration Cutover**:
Staging a Personal store as untrusted input into a fresh Protected directory, verifying every version, then adopting it through Protected setup before publishing the binding.
_Avoid_: vault move, upgrade
_Subsystems_: keyspout-cli
_Files_: crates/keyspout-cli/src/protected.rs, crates/keyspout-cli/src/protected_cmd.rs, crates/keyspout-cli/src/setup.rs
_Relates to_: Setup, Installation Binding, Migration
_History_:
- 2026-12-18 (crate-context): Term introduced for the CLI crate.
- 2026-12-20 (protected-ui-wp5): Status and restore/migration JSON expose the staged marker and incomplete cutover until setup adoption.

**Backup Archive**:
The encrypted authenticated archive of vault, name index, records, ledger and schedule that excludes agent keys, tokens, CLI review state, jobs and binding.
_Avoid_: backup file, export
_Subsystems_: keyspout-cli
_Files_: crates/keyspout-cli/src/protected.rs
_Relates to_: Store, Migration Cutover
_History_:
- 2026-12-18 (crate-context): Term introduced for the CLI crate.

**Saved Configuration**:
The `0600` `$KSP_HOME/config.json` written by `ksp install` and Setup, remembering mode, role, operator_user, agent, interval_secs, no_scheduler and the OS-level `ksp` path in installed_bin without storing a password, `KSP_PASSPHRASE`, `BW_SESSION`, private agent key or issued token.
_Avoid_: prefs, settings file, env file
_Subsystems_: keyspout-cli
_Files_: crates/keyspout-cli/src/config.rs, crates/keyspout-cli/src/install.rs, crates/keyspout-cli/src/setup.rs
_Relates to_: Setup, Mode, Operator, Keyspout app
_History_:
- 2026-12-19 (install-command): Term introduced for the remembered `operator_user` and install choices.

**Full Reset Backup**:
The encrypted authenticated full-store archive written under `$KSP_HOME/backups/` before a setup reset; it includes vault, records, name index, Personal agent keys, signed CLI review state, schedule, proof and binding, and is verified before anything is deleted.
_Avoid_: snapshot, store copy, partial backup
_Subsystems_: keyspout-cli
_Files_: crates/keyspout-cli/src/reset.rs
_Relates to_: Setup, Store, Backup Archive
_History_:
- 2026-12-19 (no-admin-quickstart): Term introduced for the setup reset path.

## Relationships

- **Keyspout app** and **Operator** are the two distinct identities in an **Installation Binding** (the Keyspout app is non-admin; the Operator may be a standard or admin account, but is not root); **Operator Agent** processes run as the Operator.
- A **CLI Share Review** pins a **Share Request** for keyspout before the signed **Share Decision**; the **Agent Private Directory** holds the agent keys and fetched token while the **Cooperative Use Counter** is only a best-effort local limit.
- A **Share Reference** names an approved **Share** in the signed decision and token header.
- **Migration Cutover** and **Backup Archive** recover vault data while keeping issued tokens and agent private keys out of the restored state.

## Flagged Ambiguities

- "owner" was used for the root product role and the specific OS account. Resolved: the account is the **Keyspout app**; Keyspout-side commands are those run by that UID.
- "reference" in a run command is an issued share id. Resolved: **Share Reference** is the signed share id, never a filesystem path.
