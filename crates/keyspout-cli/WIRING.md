# WIRING: keyspout-cli

## User Experience

The `ksp` binary. Commands include `install`, `setup`, `secret`, `import`,
`agent`, `share` (Personal `--with` and Protected signed `catalog`,
`request`, `requests`, `review`, `approve`, `deny`, `status`, `fetch`),
`token list|inspect`, `revoke`, `run`, `team`, `backup`, `restore`, `migrate`,
`status`, `sweep` and role-scoped `ui`. Every command refuses with one sentence
naming the accepted form. Values come from stdin or a file, never argv; a
value never appears in a listing or a JSON document. `import` reads a path,
`--stdin` bytes, or `--from bitwarden`; `--preview` parses and lists names
without opening the vault or asking for a password. `token list` and `token
inspect PATH` report header metadata only (and mark malformed files invalid)
without opening a sealed value. `install` detects Personal, the Keyspout app
role or the Operator role, shows the changes, asks for confirmation (`--yes`
skips it, `--confirm yes` is the typed reviewed confirmation), uses the single
OS-level `ksp` binary
(`/usr/local/bin/ksp` or `/opt/homebrew/bin/ksp`), writes
`$KSP_HOME/config.json` and runs setup when no vault exists. It never copies
the binary. Protected owner `install --scheduler` overrides a saved opt-out. For an
existing binding it reinstalls the user job using the armed interval and skips
vault setup. Desktop setup checks the automatic run before reporting success. `setup` writes a per-user launchd
sweep job and attempts to load it without root unless `--no-scheduler` or
`KSP_HOME` is set; a refused load leaves the plist and prints the optional
`sudo launchctl bootstrap gui/<uid> <plist>` command plus manual `ksp sweep`.
Setup loads the user LaunchAgent in `gui/<uid>` or the `user/<uid>` Background
session without root and never invokes `su`; an Operator-side install is run
by signing in as the Operator account.
`setup --reset [--yes | --confirm reset]` writes and verifies a full
encrypted backup before deleting either mode's store, preserving
`config.json`; a wrong `--confirm` phrase refuses and leaves the vault intact.
Reset stops after deletion in both modes and never reinstalls a vault; run
`ksp setup` again.

`ksp ui` detects the account's role (Personal, Protected Operator or
Protected Keyspout app) and serves only that role's page and allowlist
through `POST /api/invoke`, which runs this binary with `--json` and
returns `{ok, exit, document, stdout, stderr}`. The Keyspout-only UI action
`pick-recovery archive|folder|backup` instead asks the platform for a path
on a separate thread. It accepts no extra fields. Cancellation returns a null
path. The CLI still validates every recovery operation. Each service binds
`127.0.0.1` on an ephemeral port, requires an exact loopback Host and
Origin, and guards every `/api` call with a random per-run bearer token. No
cross-account endpoint, daemon or automatic launch exists. Direct CLI
behavior is unchanged, including the signed sharing workflow (ADR 0031).
`GET`/`POST /api/session` reports the role, lock state, cache preference,
expiry, remaining seconds and last decision. `POST /api/unlock` verifies the
vault password; for the Protected Keyspout role it caches the zeroized
password in memory for an absolute lifetime of 15 minutes by default, which
the user may set as 0 to 1440 whole minutes through `POST /api/cache` (saved
as non-secret `ui_cache_minutes` in `config.json`, applied to the next unlock
without changing the current expiry). With caching off, unlock reports
`verified: true` and stays locked; a later `/api/invoke` may then carry the
password in its request body for that call only, and it is not retained.
`POST /api/lock` clears the cached password immediately; an expired session
clears on read or use. The page renders an explicit approval/denial
confirmation with the pinned Record fields; a valid cache may authenticate
that confirmed action.

Protected CLI-only sharing adds short-lived commands and no resident runner:

- Any local account: `ksp share catalog` reads public secret names and
  enrolled agent fingerprints; `ksp agent enroll NAME` creates Operator-home
  recipient/request keys and writes a public enrollment request.
- Operator: `ksp share request NAME --agent AGENT --for DURATION --uses N`
  writes a signed Share Request; `ksp share status ID --agent AGENT` polls
  the response; `ksp share fetch ID --agent AGENT` verifies and copies the
  approved token into the agent private directory; `ksp run --token PATH
  --agent AGENT -- COMMAND...` verifies and delivers one value through the
  child environment. `ksp agent list` reads only local public keys and their
  approved/pending/mismatch/ready state; `ksp share requests-own [--agent
  NAME]` reads only this Operator's own signed requests with verified status,
  fetched token path and next action. `ksp status` reports role, accounts,
  vault id, binding version, home, trusted/installed binary, config path and
  next step.
- Keyspout app: `ksp agent pending` checks the public exchange and returns
  outstanding public key pairs and their review digests. The Keyspout web
  allowlist requires `agent approve NAME --reviewed DIGEST`. The CLI retains
  `ksp agent approve NAME`, `ksp share requests`, `ksp share
  review ID`, `ksp share approve ID` and `ksp share deny ID`; `ksp setup
  --reset --confirm reset` is the only UI-allowlisted setup shape; review and
  approval/denial read the vault password from `/dev/tty` twice across
  short-lived processes and never accept it in argv, environment, stdin or
  a file. When the account-local Keyspout role UI service spawned the
  process, the password arrives on the inherited descriptor channel
  instead (ADR 0031); reset through that channel reuses the same password
  for the fresh vault and the service updates its vault id and clears its
  session.

CLI reviews and decisions stay in `cli-reviews/`, `cli-decisions/` and
`cli-state/`. Personal direct shares remain Personal-only. The Protected
sharing workflow uses no resident daemon, detached worker, account switch,
`su`, `sudo` or `doas`. `ksp ui` is a separate, explicitly foregrounded
role service for the signed-in account (ADR 0031).

## Optional desktop session

`ksp ui --desktop ROLE` verifies that the discovered account matches the
requested Protected role. Read a four-byte big-endian size followed by a UTF-8
JSON object with `path` and `body`. Each reply uses the same framing and contains
one JSON response object. Inbound requests are capped at 256 KiB. Close stdin
to end the session. No HTTP listener or bearer URL is created. The dispatcher
checks the existing role allowlist. The Vault requires a new password for
writes and reveal even when the session caches a password for review or listing.
The macOS adapter owns launch, private pipe creation and peer authentication.

## Data Flow

- Crate arguments in, stdout (prose or one JSON document) and stderr out.
- Vault password: for UI children the inherited descriptor `3` marked by
  `KSP_UI_PASSWORD_FD=3` (read, closed and unmarked at process start, then
  zeroized in memory); otherwise `KSP_PASSPHRASE` or a terminal prompt;
  never argv. Direct Protected review/approval/denial reads `/dev/tty`
  and refuses `KSP_PASSPHRASE`.
- Saved configuration: `config.rs` reads and writes `$KSP_HOME/config.json`
  (`0600`, atomic replace). `install` writes `mode`, `role`, `operator_user`,
  `agent`, `interval_secs`, `no_scheduler` and `installed_bin`; `setup` and
  `migrate` read `operator_user` after `--operator` and `KSP_OPERATOR_USER`;
  the Protected Keyspout UI writes the non-secret cache preference
  `ui_cache_minutes` (absent means the 15-minute default, 0 disables). The
  file never holds the vault password, `KSP_PASSPHRASE`, `BW_SESSION`,
  private agent keys or issued tokens.
- `import --from bitwarden`: runs `bw list items --raw` and `bw get item <id>`
  with `BW_SESSION` in the environment; reads `login.password` by item id.
- `share` reads the latest record through the sealed name index in Personal
  mode and writes a signed token to the output path, default
  `shares/<name>-<agent>.ksp`; Protected CLI sharing instead writes a signed
  request, pins a CLI review, signs a decision, and seals a token only on
  approval. Personal `token list|inspect` scans `shares/*.ksp`, verifies each
  token's own header signature, matches its recipient public key to an
  enrolled agent, and reads the `.uses` sidecar for remaining uses; the
  sealed value is never opened. Protected mode refuses token read models.
- `import --preview` parses `.env` text from a path or stdin without a vault
  or password; reset through the UI channel reuses the single delivered
  password for the fresh vault instead of prompting a second time.
- The File Exchange under `/Users/Shared/keyspout-requests` (Operator-owned)
  and `/Users/Shared/keyspout-responses` (keyspout-owned) carries request,
  decision and token files; each command validates owner, mode, ACL, regular
  file and no symlink before reading or writing.
- Protected CLI `run --agent` loads the agent's private recipient and
  request keys from `~/.keyspout-agents/<agent>/`, verifies the decision and
  token issuer/recipient/key ids/expiry/share id, updates the cooperative
  use counter and removes the fetched token when spent.
- Personal `run` verifies the token signature, recipient, expiry and use
  count, then gives the child the value in its environment.
- Protected setup runs only as `keyspout`, needs no OS administrator, reads
  the Operator account from the terminal or `KSP_OPERATOR_USER`, writes a
  resumable non-secret journal, validates both accounts, the Keyspout home
  (`0711`), `$KSP_HOME` (`0711`) and the single OS-level trusted binary
  (`/usr/local/bin/ksp` or `/opt/homebrew/bin/ksp`), writes the vault and v2
  binding, and writes `$KSP_HOME/protected.json` (`0644`) directly.
  `backup`/`restore`/`migrate` operate on the Protected store and never print
  a value; backup refuses an existing destination, symlink or non-directory
  parent; restore and migration validate the archive path and size, verify
  every record, write a staged-adoption marker and report `staged: true` and
  `cutover_complete: false`; Keyspout status reports `staged_migration` until
  adoption. `setup --reset` writes a full encrypted verification backup under
  `$KSP_HOME/backups/` before deletion and reports `reset_complete`.
- Protected sharing pins one CLI review under the store lock, mints a
  signed decision and recipient-sealed token only after terminal approval,
  and validates the pinned issuer, token binding, recipient, expiry, uses
  and decision binding before clearing inherited credentials and setting one
  variable in the child environment.
- `sweep` in Protected mode clears the prior proof, expires pending CLI
  reviews, removes terminal review state, withholds the proof on
  unreadable/undeletable entries and writes the proof only after a complete
  pass. Setup writes a user LaunchAgent (`org.keyspout.protected.sweep`) with
  a pre-created `0600` log under `$KSP_HOME/sweeper/`, attempts an
  unprivileged user-domain load, and reports the optional "sudo" fallback on
  failure.

## State Ownership

Reads and writes through `keyspout-store` under `KSP_HOME`. There is no
binary under `KSP_HOME` or in an account: both accounts run the single
OS-level `ksp`. Each role UI service holds only its session's unlocked
password (zeroized; never for the Operator role) and the random session
token printed in its URL. CLI review and approval/denial unlock only inside
one command and zeroize the password on exit. The Operator home owns `~/.keyspout-agents/<agent>/` private keys,
fetched tokens, decisions and the best-effort cooperative use counter;
keyspout never writes those private key files.

## Host Dependencies

| Call | Credential | Error handling |
|---|---|---|
| filesystem | OS permissions | typed error with the path, exit 1 |
| `bw` (Bitwarden CLI) | `BW_SESSION` env in Personal; verified path and cleared child env (only `BW_SESSION` plus system values) in Protected | refusal names the missing variable or the failing command |
| platform sweep job (`launchctl bootstrap gui/<uid>` then `user/<uid>`) | none; per-user LaunchAgent under the active account home | error names the path; a failed write fails setup, a refused load prints fallback and keeps manual `ksp sweep` |
| platform account/ACL/browser helpers | OS account records and local user session | non-macOS targets return one explicit unsupported-platform refusal |
| File Exchange ACLs under `/Users/Shared/keyspout-{requests,responses}` | owner account directories and per-user `list,search` / `read` ACLs; no peer write or inheritance | wrong owner, mode, ACL, symlink or unexpected file returns a typed refusal before content is read |
| `/dev/tty` password prompts for CLI review/approval/denial | vault password read with echo disabled; never argv, environment, stdin or a file | wrong password, cancellation, EOF or timeout writes no token and returns a typed refusal |
| inherited descriptor `3` password channel (`password_channel.rs`) | vault password written by the local UI service only; child reads and closes it before spawning descendants; marker names only the descriptor | missing, invalid or oversized data yields no password; the password is zeroized in memory and never logged |
| `sh`/any child in `ksp run` | one reviewed variable in env; inherited `KSP_*` and `BW_SESSION` removed | child exit status propagated |

## CDP Hooks

None in this crate's binary; the Personal UI page selectors live in
`web/WIRING.md`. Protected CLI sharing has no browser selectors.

## Verification

| Claim | Check |
|---|---|
| CLI (non-UI) sharing enrolls public keys, swaps signed files and returns a verified token without a daemon | `scripts/ksp-guest-protected-sharing-e2e.sh` |
| Approval requires the vault password, pins the exact Record and refuses wrong passwords and tampered requests | `scripts/ksp-guest-protected-sharing-e2e.sh`; `cargo test --workspace` |
| Agent private keys stay in the Operator home; keyspout stores no operator private key | `scripts/ksp-guest-protected-sharing-e2e.sh` |
| CLI share reviews and decisions use only `cli-reviews/`, `cli-decisions/` and `cli-state/` | `scripts/ksp-guest-protected-sharing-e2e.sh`; `scripts/ksp-guest-protected-cli-e2e.sh` |
| Setup, import, sweep, restore and migration work with the signed CLI workflow | `scripts/ksp-guest-protected-lifecycle-e2e.sh` |
| Token metadata lists valid/invalid tokens without values | `cargo test -p keyspout-cli --test e2e token_list_and_inspect_report_metadata_without_the_value` |
| Import preview reads names without a vault and stdin imports | `cargo test -p keyspout-cli --test e2e import_preview_reads_names_without_a_vault_and_stdin_imports` |
| Reset and install accept only their exact confirmation phrase | `cargo test -p keyspout-cli --test e2e setup_reset_requires_the_typed_phrase_without_yes`, `install_confirm_accepts_only_yes` |

## Personal review commands

main.rs renders missing-argument help before discovery. cli.rs dispatches agent migrate-key to the store, reviewed path imports to import.rs and reset --reinstall to setup.rs and install.rs. share.rs resolves token stems for inspection and checks the expected public ephemeral key on revocation. ui.rs accepts reviewed file imports from Personal and Protected Keyspout.
Protected dispatch passes the reviewed flag to import.rs under the store lock.
The reviewed_entries helper compares the parsed keys with the ordered JSON array
from stdin before import_entries can write. The typed reinstall stays Personal. Run cargo test -p keyspout-cli --test e2e with closed stdin.
