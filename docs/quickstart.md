# Keyspout quickstart

Keyspout keeps secrets in a local vault and lets an Operator Agent use one
secret without putting its value in argv, a log or a web page.

## The three actors

- **The Operator** (`myuser` in the examples): the human who creates signed
  share requests and runs approved tokens.
  - May be a standard or admin OS user account (not root and not the Keyspout app account).
  - Operator Agents run in that account.
  - In Personal mode this is the only account.
- **The Keyspout app** (`keyspout` in the examples): the protected OS account
  that owns the Protected vault.
  - Runs Protected setup, secrets, review/approval, backup, restore, migrate
    and sweep.
  - Is a standard non-admin OS user account.
- **Operator Agents**: agent processes that run as the Operator's OS user.
  - Enroll public keys, sign share requests and use approved tokens through
    `ksp run`.
  - Never receive the vault password or open the Protected store.

## Pick a mode

| Mode | Use it when | Vault lives in | What it protects |
|---|---|---|---|
| **Personal** (default) | the Operator and its Operator Agents use one macOS account | the Operator's account, under `~/.keyspout` | sealed values and names; file permissions do not separate Operator Agents from the Operator account |
| **Protected** (macOS) | Operator Agents run as the Operator, separate from the vault | the Keyspout app, under `/Users/keyspout/.keyspout` | direct vault and private record access; every signed share request is reviewed explicitly by the Keyspout app |

- Both modes use the same `ksp` binary.
- Personal is the fastest first run.
- Protected needs two Standard macOS accounts and no OS administrator for
  Keyspout itself.
- No `ksp` command asks for, looks up or uses the OS administrator.

## Before you start

**Goal:** install the one OS-level `ksp` binary.

There is only one `ksp` binary on the machine. It is installed at the OS level
so neither `keyspout` nor `myuser` can modify it:

- Homebrew installs it where Homebrew keeps binaries: `/opt/homebrew/bin/ksp`
  on Apple Silicon or `/usr/local/bin/ksp` on Intel.
- A build installed by the administrator lives at `/usr/local/bin/ksp`.
- Both accounts run that one binary. `ksp install` never copies it into an
  account and never creates a private `ksp` copy.

### Install both Mac apps and the CLI

[Keyspout 2.0.0](https://github.com/bruj0/keyspout/releases/tag/v2.0.0) is the latest stable release.
Choose one installation method. Keep your v1 vault separate from v2.

On macOS 14 or later, download the [universal image](https://github.com/bruj0/keyspout/releases/download/v2.0.0/Keyspout-2.0.0-universal.dmg) and open
**Keyspout.pkg**. Or use Homebrew to install the same package.

```sh
brew install --cask bruj0/tap/keyspout
```

This build has no Apple notarization. See the [installation guide](https://bruj0.net/keyspout/docs/#desktop-setup)
before you open it. Approve a missing standard vault account only if you
intend to create it. Type a new vault password twice in Terminal.
After setup, run `/usr/local/bin/ksp --version`. Expect `ksp 2.0.0`.
Setup binds Protected mode and checks that the first scheduled sweep succeeds.
Continue with
[agent enrollment](https://bruj0.net/keyspout/docs/#desktop-enroll).

### CLI only

Run `brew install bruj0/tap/ksp` for the stable CLI without the desktop apps.
Expect `ksp 2.0.0` from the version check below. If you see v1, stop and check PATH.

- The OS administrator is needed only for this one-time binary install.
- No `ksp` command asks for, looks up or uses the OS administrator.
- Neither the Keyspout app nor the Operator account owns the binary or can
  write it or its parent directories.
- Check that both accounts resolve the same binary:

**As either account:**

```bash
command -v ksp
ksp --version
```

- If `ksp` is not on your PATH, add the OS-level bin directory
  (`/usr/local/bin` or Homebrew's `bin` directory) to PATH once.
- Never paste a secret value into a command line. Put it in a file or send it
  on standard input.

## Personal mode: day one

**Goal:** one working vault in the Operator's account, one secret shared with
an Operator Agent, and one verified run.

Sign in as the Operator (the same account where Operator Agents run).

### 1. Install and set up

**As the Operator:**

```bash
ksp install
```

`ksp install` does the following:

- Detects Personal mode and shows every change before asking.
- Checks that it is running from the single OS-level `ksp` binary.
- Waits for you to type `yes` (use `--yes` in a script).
- Writes `~/.keyspout/config.json` with the Operator account and these
  install choices.
- Runs setup: vault password twice, first agent, sweep schedule, first sweep
  and a launchd user job.

Options:

- `--agent NAME`: name of the first agent (default `cursor`).
- `--interval-secs N`: sweep interval in seconds (default `3600`).
- `--no-scheduler`: do not write the launchd job; run `ksp sweep` yourself.
- `--yes`: skip the confirmation prompt.

If a vault already exists, `ksp install` updates the configuration and leaves
the vault alone. To replace it, use `ksp setup --reset` below and then run
`ksp setup` again for a fresh vault.

**Done when:** `ksp status` shows the vault, agent and sweep proof.

### 2. Check the vault

**As the Operator:**

```bash
ksp status
```

- Expect the vault path, `Mode: personal`, the agent list and a recent sweep.
- `ksp status` works without unlocking when it only lists metadata.

### 3. Add secrets

Import every `NAME=value` line of a `.env` file:

**As the Operator:**

```bash
ksp import ./my-project/.env
```

Example result:

```text
Imported 2 of 2 name(s) from env:.env; 0 unchanged.
```

- Preview the names before writing them, without a vault or password:
  `ksp import --preview ./my-project/.env`. `ksp import --preview --stdin`
  reads the same bytes from standard input; `ksp import --stdin` writes them.

Store one value from standard input:

**As the Operator:**

```bash
ksp secret set API_KEY
```

- In a terminal, the command reads until end of file, then asks for the vault
  password.
- In a script, pipe the value and set `KSP_PASSPHRASE`:

**As the Operator:**

```bash
printf '%s' "$API_KEY_VALUE" | KSP_PASSPHRASE='...' ksp secret set API_KEY
```

- `ksp secret set` never takes the value in argv.
- `ksp secret list` shows names, versions and import sources only.
- `ksp secret get NAME` prints the latest value.
- `ksp secret rm NAME` removes the secret and every version.
- `list`, `get` and `rm` ask for the vault password or read
  `KSP_PASSPHRASE`.

### 4. Share one secret with an Operator Agent

**As the Operator:**

```bash
ksp share API_KEY --with cursor --for 1h --uses 1
```

- The output names the token file, by default
  `~/.keyspout/shares/API_KEY-cursor.ksp`.
- A share lasts for the requested time, uses the requested number of runs and
  needs a fresh sweep proof.
- The token is addressed to the agent key and signed by the issuer key
  derived from the vault.
- Another Operator Agent cannot open it; editing the header breaks the
  signature.

### 5. Run the secret as an Operator Agent

**As an Operator Agent:**

```bash
ksp run --token ~/.keyspout/shares/API_KEY-cursor.ksp -- sh -c 'printf "%s" "$API_KEY"'
```

- `run` verifies the token signature, recipient, expiry and remaining uses.
- It copies the named value into the child environment and spends one use.
- It never puts the value in argv.
- If the proof is missing or stale, the run fails and names `ksp sweep`.

Inspect Personal share tokens without opening their values:

**As the Operator:**

```bash
ksp token list
ksp token inspect ~/.keyspout/shares/API_KEY-cursor.ksp
```

- `token list` and `token inspect` show the token recipient, expiry, uses and
  status (`active`, `spent`, `expired` or `invalid`) from signed header
  metadata and the `.uses` sidecar only.

Revoke a share before its time:

**As the Operator:**

```bash
ksp revoke ~/.keyspout/shares/API_KEY-cursor.ksp
```

### 6. Open the UI

**As the Operator:**

```bash
ksp ui
```

- The service prints a loopback URL. Open it and unlock with the vault
  password.
- It can add, import, reveal, remove and share secrets with the same checks as
  the CLI.
- The page holds no key and reads no file.
- It shows names and metadata only until you reveal or list a value.
- It never sends a secret value to the browser before a reveal or list
  command.

### 7. Keep cleanup scheduled

- The launchd job is a schedule, not proof that a sweep ran.
- `ksp sweep` removes expired token files, reports entries it could not
  remove and writes the proof.
- A share is admitted only while the proof is younger than twice the declared
  interval (one hour by default).
- When the proof is older, `ksp share` refuses and names `ksp sweep`.

**As the Operator:**

```bash
ksp sweep
```

### Reset the Personal vault

To back up, verify and delete an existing Personal vault:

**As the Operator:**

```bash
ksp setup --reset
```

- Reset asks for the vault password.
- It writes and verifies an encrypted backup under
  `~/.keyspout/backups/reset-<timestamp>.json`.
- It shows what it will delete and asks for an explicit confirmation.
- Only an exact confirmation proceeds; `--confirm reset` is the typed
  reviewed confirmation (the UI uses it) and `--yes` supplies it in a script.
- A failed backup or verification deletes nothing.
- The saved configuration is kept.
- Reset stops after deleting the vault; it does not create a new vault or
  reinstall the sweep job. Run `ksp setup` (or `ksp install`, or the UI Setup
  form) afterwards to create a fresh vault.
- `ksp setup --reset` on a machine with no vault refuses and creates nothing.

## Protected mode: day one (macOS)

**Goal:** the vault and private records live in the Keyspout app account
`keyspout`. The Operator (`myuser`) and its Operator Agents run in the
Operator account. Signed-file sharing enrolls public agent keys and keeps the
agent's private keys under the Operator home.

What Protected gives you:

- The Operator account cannot list the private records or open the vault. It
  can read the public discovery marker, the plaintext name index, approved
  public enrollments and the signed files meant for it.
- Secrets are shared only after an explicit review and approval by the
  Keyspout app.
- The signing workflow uses signed request and decision files; it needs no
  resident daemon, cross-account listener or implicit account switch. Each
  account may start its own foreground role page with `ksp ui` (ADR 0031).

What Protected does not do:

- It does not isolate two Operator Agents that share the Operator account.
- Names are public metadata: any local account that can read the catalog sees
  secret names, but not values or private records.
- Offline use limits and revocation are best effort. A copied token and the
  agent's private key can decrypt without the store; rotate the upstream
  credential after suspected disclosure.
- Use separate OS accounts or VMs when Operator Agents must not see each
  other's plaintext.

### 1. Create two Standard accounts

- Open System Settings > Users & Groups.
- Create two Standard accounts with passwords:
  - `keyspout` for the Keyspout app.
  - `myuser` for the Operator.
- Put neither account in the administrator group.
- System Settings uses the normal macOS administrator prompt for this one-time
  account creation.
- No `ksp` command asks for or uses the OS administrator.
- The Keyspout app account `keyspout` must not be an administrator.

### 2. Install and set up as the Keyspout app

Both accounts use the one OS-level `ksp` binary installed in **Before you
start**. Sign in as `keyspout` and install:

**As the Keyspout app (keyspout):**

```bash
command -v ksp
ksp --version
ksp install --operator myuser
```

`ksp install` does the following:

- Detects Protected mode and the Keyspout app role.
- Shows the Keyspout app, the Operator account, the OS-level binary and every
  change.
- Waits for you to type `yes` (use `--yes` in a script).
- Writes `/Users/keyspout/.keyspout/config.json`, including `operator_user`.
- Runs Protected setup: account checks, private home and store modes, vault
  password twice, sweep schedule, first sweep, discovery marker and user
  LaunchAgent.

Options:

- `--operator NAME`: Operator account name; saved in the configuration.
- `--interval-secs N`: sweep interval in seconds (default `3600`).
- `--no-scheduler`: do not write the launchd job.
- `--yes`: skip the confirmation prompt.

Setup behaviour:

- It needs no extra privileged account and never invokes `sudo`.
- It writes a resumable non-secret journal and refuses a duplicate or
  concurrent run.
- It writes the vault under `/Users/keyspout/.keyspout`; no agent key is
  created. Agents enroll explicitly after setup.
- It writes the marker directly at
  `/Users/keyspout/.keyspout/protected.json` (`0644` under the `0711` store
  root).
- It writes a user LaunchAgent at
  `/Users/keyspout/Library/LaunchAgents/org.keyspout.protected.sweep.plist`.
- It loads the job without root, in `gui/<uid>` when that account has a GUI
  login or in the per-user Background session otherwise.
- If launchd refuses, setup keeps the plist, prints the exact optional
  `sudo launchctl bootstrap gui/<uid> <plist>` command, and says to run
  `ksp sweep` manually before sharing.

No account-switch fallback:

- Setup never switches accounts with `su` or `sudo`. When the Operator
  account needs configuration, setup tells the Operator to sign in and run
  `ksp install` on that account.
- Sharing uses explicit account sign-in and signed files, not `su` or a
  background daemon.
- Never configure `su`, `sudo` or any passwordless switch that gives the
  Operator account access to the Keyspout app without its password, because
  an Operator Agent could use that switch to open the vault.

**Done when:** setup prints the vault, the Operator account, the marker path
and the sweep job.

The trusted binary:

- It must be the single OS-level `ksp` at `/usr/local/bin/ksp` or
  `/opt/homebrew/bin/ksp` (or a Homebrew symlink that resolves into its
  prefix).
- It must be owned by root or an administrator account that is neither
  `keyspout` nor `myuser`; neither account may modify the binary or any
  ancestor directory.
- It must be executable, without group or other write permission, with no
  extended ACL.
- `ksp` rechecks the path and the current executable before Protected
  commands.

### 3. Install in the Operator account

Sign in as the Operator's account (`myuser`), after step 2 has written the
discovery marker. This uses the same OS-level binary; do not copy it.

**As the Operator (myuser):**

```bash
command -v ksp
ksp install
```

`ksp install` does the following:

- Detects Protected mode and the Operator role from the marker.
- Shows the OS-level binary and the config path, then asks for confirmation.
- Writes `/Users/myuser/.keyspout/config.json`.
- Does not create a vault or run setup.
- Never copies the binary into the account.

### 4. Verify both accounts

**As the Keyspout app (keyspout):**

```bash
ksp status
```

**As the Operator (myuser):**

```bash
ksp status
```

- The Keyspout app sees the Protected store details.
- `ksp status --json` for the Operator reports the mode and role, both account
  names, vault id, binding version, home, trusted and installed binary, config
  path, whether configuration exists and the next handoff step.
- The Operator can open the discovery marker and public catalog or enrollment
  metadata only; it cannot list private record directories or read vault
  files, issued tokens or CLI sharing state.

### 5. Add secrets and share with signed files

Keyspout-side secret changes use the vault password. This workflow keeps the
UI stopped and starts no daemon, listener or worker. Each command is short
lived; the human changes accounts explicitly.

Set one secret from standard input and import a `.env` file the Keyspout app
can read:

**As the Keyspout app (keyspout):**

```bash
ksp secret set DATABASE_URL
ksp import /path/to/file.env
```

**As the Operator (myuser):** enroll the agent and create a signed request.

```bash
ksp agent enroll build
ksp share catalog
ksp share request DATABASE_URL --agent build --for 1h --uses 2
```

- `ksp agent enroll build` creates `~/.keyspout-agents/build/recipient.key`
  (X25519) and `~/.keyspout-agents/build/request.key` (Ed25519), both mode
  `0600`, and writes a public-only enrollment request to
  `/Users/Shared/keyspout-requests/build/enroll.json`.
- `ksp share catalog` lists public secret names and currently approved agent
  fingerprints; the newly enrolled agent appears after `ksp agent approve`.
  It works from any local account and never shows values, vault keys or
  private keys.
- `ksp share request ...` writes a signed request and prints its request id.
  Use that id below as `REQUEST_ID`. The request contains no token and no
  secret value.
- `ksp agent list` lists local public agent keys with state `ready`,
  `pending`, `approved` or `mismatch`; it reads only the Operator home public
  keys and store enrollments. `ksp share requests-own [--agent NAME]` restores
  this Operator's own signed request list with verified status, fetched token
  path and next action; neither command opens the vault or reads private key
  material.

Switch to the Keyspout app account in the normal macOS account UI (or sign in
as `keyspout`). Do not use `su` or a passwordless switch for this workflow.

**As the Keyspout app (keyspout):** approve enrollment, review and decide.

```bash
ksp agent approve build
ksp share requests
ksp share review REQUEST_ID
ksp share approve REQUEST_ID
```

- `ksp share review` asks for the vault password on the terminal, pins the
  exact Record version and fields, prints them and exits without a token.
- `ksp share approve` asks for the vault password again, rechecks the same
  pinned Record and writes the sealed token and signed approval decision.
  A wrong password or a changed request writes no token.
- To deny the reviewed request instead, run `ksp share deny REQUEST_ID`.
  It asks for the vault password and writes a signed denial with no token.
  A cancelled or timed-out prompt creates no token; the request then waits
  for its declared expiry unless explicitly denied.
- `keyspout` never receives the agent's private keys.

**As the Operator (myuser):** poll, fetch and run.

```bash
ksp share status REQUEST_ID --agent build
ksp share fetch REQUEST_ID --agent build
ksp run --token ~/.keyspout-agents/build/requests/REQUEST_ID/token.ksp \
  --agent build -- sh -c 'printf "%s" "$DATABASE_URL"'
```

- `status` reports `pending`, `approved`, `denied` or `expired` after
  checking the signed files; `fetch` verifies the decision and token and
  copies them into the agent's private directory idempotently.
- `run` verifies the issuer signature, recipient, vault id, share id and
  expiry, then sets the variable only in the child's environment.
- The local uses counter under `~/.keyspout-agents/build/counters/` is a
  cooperative limit, not enforcement. A copied token and private key can
  decrypt offline; revocation cannot recall copies. Expiry and signatures
  still apply, and upstream credentials should be rotated after suspected
  disclosure.

### 6. Backup, restore and migration

Back up the Protected store as the Keyspout app:

**As the Keyspout app (keyspout):**

```bash
ksp --json backup /Users/keyspout/protected-backup.json
```

- The archive is encrypted and authenticated.
- It excludes agent private keys, issued tokens, counters, CLI review and
  decision state, jobs and the binding.
- Choose a fresh destination path: backup refuses an existing file, symlink
  or non-directory parent instead of replacing an earlier archive.
- Backup, restore and migration ask for the vault password or read
  `KSP_PASSPHRASE`.

Restore into a fresh directory:

**As the Keyspout app (keyspout):**

```bash
ksp --json restore \
  /Users/keyspout/protected-backup.json \
  --into /Users/keyspout/.keyspout-restore
```

- Restore verifies every version into a fresh directory.
- Old tokens and agent keys do not revive.
- Restore and migration JSON report `staged: true` and `cutover_complete:
  false`; `ksp status` as the Keyspout app reports `staged_migration` until
  setup adopts the copy.

Move an existing Personal vault into Protected mode on a machine that is not
yet bound:

- Keep the Personal store as a separate backup.
- Make the source path readable by `keyspout`.
- Run migration as the Keyspout app.
- `--from` is the existing Personal store root; `--into` is a fresh Protected
  staging directory.
- `ksp migrate --help` prints the same steps.
- Migration stages a verified copy and preserves the source; cutover is not
  complete yet.

**As the Keyspout app (keyspout):**

```bash
ksp --json migrate \
  --from /Users/keyspout/.keyspout-personal-source \
  --into /Users/keyspout/.keyspout-staged
```

- Move the reviewed staged directory to `/Users/keyspout/.keyspout`.
- Run `ksp setup` with the same vault password.
- Setup adopts the verified copy, re-enrolls agents, reinstalls cleanup and
  writes the discovery marker.
- Remove or secure the old Personal copy only after a separate Operator
  decision.
- Deletion is best effort and not erasure; rotate credentials if earlier
  copies may exist.

### Reset the Protected vault

To back up, verify and reset an existing Protected vault from the Keyspout
app account:

**As the Keyspout app (keyspout):**

```bash
ksp setup --reset
```

- Reset writes a full encrypted backup under
  `/Users/keyspout/.keyspout/backups/reset-<timestamp>.json` and verifies it
  with the vault password and binding.
- It asks for explicit confirmation. `--confirm reset` is the exact typed
  phrase for scripts and `--yes` is the non-interactive confirmation for
  scripts; on the Keyspout page, the reset dialog accepts only the typed phrase
  `reset`, keeps submit disabled for any other value, and Cancel or Escape
  writes nothing.
- Reset JSON reports `reset_complete: true` and the `reset_backup` path. The
  Keyspout page shows the verified backup path, clears its cached session and
  forgets the old vault id.
- It deletes the store contents except `backups/`. The OS-level `ksp` binary is
  outside the store and is not touched.
- It removes the marker, binding and sweep job, and stops. Reset never
  reinstalls a vault; run `ksp setup` again as the Keyspout app to create a
  fresh one. Old tokens, agent keys and bindings do not return.
- A failed backup or verification deletes nothing; a wrong confirmation phrase
  deletes nothing and keeps the verified backup.

## Saved configuration

`ksp install` writes `$KSP_HOME/config.json`:

- Personal: `/Users/myuser/.keyspout/config.json`
- Protected Keyspout app: `/Users/keyspout/.keyspout/config.json`
- Protected Operator: `/Users/myuser/.keyspout/config.json`

Fields:

- `mode` and `role`: the detected mode and account role.
- `operator_user`: the Operator account name; replaces `KSP_OPERATOR_USER` for
  `ksp setup`, `ksp migrate` and `ksp install`.
- `agent`, `interval_secs`, `no_scheduler`: install choices reused when the
  flags are omitted. `agent` names the Personal first agent; Protected setup
  does not create an agent key.
- `installed_bin`: the single OS-level `ksp` path (`/usr/local/bin/ksp` or
  Homebrew's path).
- `ui_cache_minutes`: the Protected Keyspout page's password cache lifetime in
  whole minutes from 0 to 1440; 0 disables caching, absent means 15, and a
  change applies to the next unlock.

Precedence for the Operator account:

1. `--operator NAME` on `ksp install`.
2. `KSP_OPERATOR_USER` in the environment.
3. The existing Protected binding.
4. `operator_user` in `config.json`.
5. A terminal prompt.

Never stored in the configuration:

- The vault password or `KSP_PASSPHRASE`.
- `BW_SESSION` or any other credential.
- Any agent private key, issued token or CLI sharing review decision.

## Everyday commands

Personal mode: the Operator runs these in its own account. Protected mode:
the Keyspout app runs secret changes, imports, review/approval and sweep; the
Operator runs status, enrollment, signed share requests/fetch and approved
runs.

**Personal mode, as the Operator:**

```bash
ksp status                         # store, agents, sweep and proof
ksp agent list                     # public agent names only
ksp agent add build                # add another agent key pair
ksp agent rm build                 # remove it; active shares stop working
ksp secret set NEW_KEY             # value from stdin, never argv
ksp secret get NEW_KEY             # prints the latest value
ksp secret list                    # names, versions and sources only
ksp secret rm NEW_KEY              # removes the secret and all versions
ksp import --preview ./file.env    # parse names without a vault
ksp import --stdin                 # write names from stdin
ksp token list                     # token metadata only
ksp token inspect PATH             # token metadata only
ksp sweep                          # remove expired tokens and rewrite proof
```

**Protected mode, as the Operator (myuser):**

```bash
ksp status
ksp agent enroll build
ksp agent list
ksp share catalog
ksp share request DATABASE_URL --agent build --for 1h --uses 2
ksp share requests-own
ksp share requests-own --agent build
ksp share status REQUEST_ID --agent build
ksp share fetch REQUEST_ID --agent build
ksp run --token ~/.keyspout-agents/build/requests/REQUEST_ID/token.ksp \
  --agent build -- sh -c 'printf "%s" "$DATABASE_URL"'
```

**Protected mode, as the Keyspout app (keyspout):**

```bash
ksp status
ksp agent pending
# Compare both fingerprints with the Operator. Use the displayed review digest.
ksp agent approve build --reviewed REVIEW_DIGEST
ksp share requests
ksp share review REQUEST_ID
ksp share approve REQUEST_ID             # or: ksp share deny REQUEST_ID
ksp secret set NEW_KEY
ksp secret get NEW_KEY
ksp secret list
ksp secret rm NEW_KEY
ksp import /path/to/file.env
ksp backup /Users/keyspout/protected-backup.json
ksp restore /Users/keyspout/protected-backup.json \
  --into /Users/keyspout/.keyspout-restore
ksp setup --reset --confirm reset
ksp sweep
```

- `secret list`, `get` and `rm`, and `import` ask for the vault password or
  read `KSP_PASSPHRASE`; `share review`, `share approve` and `share deny`
  read the password from `/dev/tty` and refuse argv, environment, stdin or
  file input.
- `share catalog`, `share request`, `share status`, `share fetch` and
  `run --agent` need no vault password.
- Protected `ksp sweep` and status need no vault password; secret changes,
  review, approval and denial do.

Common refusals:

- For a missing or stale proof, run `ksp sweep` as the vault owner.
  For the Mac apps, see [sweep repair](../desktop/macos/README.md#check-the-installation-and-fix-a-missing-sweep-job).
- Run says the token is addressed to another key: use the agent named in the
  token.
- Token is expired or its cooperative counter is spent: create a new signed
  share request.
- `secret list` says neither `KSP_PASSPHRASE` nor a terminal is available: run
  in a terminal or export `KSP_PASSPHRASE` in the script's environment.
- Protected commands say the marker is missing or unsafe: run Protected setup
  as the Keyspout app (`keyspout`). The marker must be a Keyspout-owned `0644`
  file under the `0711` store root and the trusted binary must be the
  OS-level `ksp` owned by root or an administrator that is neither account.
- Backup says its destination already exists or the parent is not a regular
  directory: choose a fresh output path. Restore refuses an archive that is
  not a regular file, is a symlink or is too large before asking for the
  password.
- Reset or restore says the phrase was not confirmed: nothing was deleted and
  the verified backup is kept. Type the exact phrase `reset` (or pass
  `--confirm reset` in a script).
- Operator commands such as `share review`, `share approve`, `share deny`,
  `secret` or `sweep` refuse in the Operator account; the Operator page has no
  vault unlock, review or recovery route. Do them as `keyspout`.
- Restore or migration says a staged copy is waiting: cutover is incomplete and
  `ksp status` reports `staged_migration` until setup adopts the copy.

## The UI

Each account has its own role-scoped local page started explicitly with
`ksp ui` (ADR 0031): Personal (the Operator account), Protected Operator and
Protected Keyspout app. A service reaches only its own role's allowlisted
commands and there is no cross-account endpoint; the signed-file CLI workflow
remains available in both Protected accounts.

A service binds loopback only and prints a URL carrying a per-run bearer
token. Keep that URL local; another local account cannot call the service
without the token, and every request must carry the exact loopback `Host`
(and `Origin` when present).

All three pages are the React build under `web/`, served as fixed same-origin
`/assets/app.js` and `/assets/app.css` files with a strict `script-src 'self'`
Content-Security-Policy and no runtime CDN or external font. The pages hold no
key and read no token or private file; every action goes through the CLI
service. No secret, token or password is stored in browser storage; the
Operator Settings page may keep only a non-secret default-command preference.

**As the Operator in Personal mode:**

```bash
ksp ui
```

- The service prints a loopback URL. Open it and unlock with the vault
  password.
- Panels: Overview, Secrets, Import, Agents, Shares, Run, Maintenance
  (sweep, reset and limits), Team and Setup.
- The page can import `.env` files (path or browser upload previewed through
  `import --preview --stdin`), Bitwarden logins (with `BW_SESSION` set in the
  service environment), reveal one secret at a time, remove secrets, create
  Personal shares, inspect token metadata through `ksp token list|inspect`,
  run or revoke the selected token, and reset with the typed `reset` phrase.
  A Personal reset deletes the vault and returns the page to Setup, where the
  vault can be created again.
- Destructive actions confirm in words before invoking the CLI; Cancel or
  Escape invokes nothing. Reveal clears on Hide, Escape, window blur,
  navigation and Lock.
- The allowlist accepts `status`, `sweep`, `setup` before setup or
  `setup --reset --confirm reset`, `secret set|get|list|rm`, `import PATH`,
  `import --stdin`, `import --preview PATH|--stdin`,
  `import --reviewed PATH`, `import --from bitwarden`, `token list|inspect PATH`, `agent add|list|rm`,
  Personal `share`, `revoke`, `run` and `team`.

**In Protected mode:**

- As `myuser` (Protected Operator), `ksp ui` serves only the Operator page:
  - Overview shows the binding, accounts, vault ID and next step. The public
    catalog shows counts of secrets, approved agents and agents available here.
  - Agents lists local public keys and enrollment state (`ready`, `pending`,
    `approved`, `mismatch`) and enrolls through an explicit confirmation
    dialog.
  - Requests lists only this Operator's own signed requests from
    `share requests-own` with search, state filter, count and empty state,
    creates a signed request, keeps the list after a reload, and selects a row
    for status refresh, explicit-confirmation fetch, or run.
  - In Requests, filter the Secrets list above My requests. Select Request
    beside a name and choose an approved local agent. Check the defaults of
    one hour and one use before signing. You can also start from Agents or
    New signed request.
  - Run lists request IDs. Choose More info to see the full token path.
  - Run starts with a blank command unless you saved a preference. It hides child output until you choose Show output.
  - Run offers only fetched tokens, shows the exact reviewed command and
    arguments, and confirms before invoking; Cancel or Escape invokes nothing.
  - Settings shows read-only install/account status and stores only the local
    default-command preference. The page has no vault unlock, review, recovery
    or reset control and cannot decide requests.
  - The allowlist accepts `status`, `share catalog`,
    `share request NAME --agent AGENT [--for D] [--uses N]`,
    `share status ID --agent AGENT`, `share fetch ID --agent AGENT`,
    `share requests-own [--agent NAME]`, `agent enroll NAME`, `agent list`,
    `run --token PATH --agent NAME -- COMMAND...` and `team`.
- As `keyspout` (Protected Keyspout app), `ksp ui` serves only the Keyspout
  page:
  - It shows an explicit unlock, the pending request queue and exact Record
    review, enrollment approval, secret and import management, recovery and
    sweep.
  - Approval and denial each open a separate confirmation dialog naming the
    request, secret, agent, pinned Record version/digests, expiry and uses;
    only dialog Submit invokes the decision. Cancel or Escape writes nothing.
  - In Import, choose Paste .env and paste the contents into the field.
    Review the names and click Import. Operators can see these names.
  - Recovery opens file and folder dialogs on the Keyspout desktop. Enter
    paths directly if that account has no active desktop. For restore and
    migration, choose a parent and check the suggested new folder name.
  - Recovery shows explicit restore and migration dialogs naming archive or
    source, destination and staged consequences; a visible card reports
    `Staged copy verified; cutover is incomplete.` and the `staged_migration`
    marker until setup adopts the copy.
  - Reset opens a dialog that accepts only the typed phrase `reset`, keeps
    submit disabled for any other value, shows the verified backup path, clears
    the page's cached session and leaves no vault until `ksp setup` runs again.
    Cancel or Escape writes nothing.
  - The page never runs a command with a token and cannot create or fetch
    requests. The allowlist accepts `status`, `sweep`, `share
    requests|review|approve|deny`, `agent list|pending|approve NAME --reviewed DIGEST|rm`, `secret
    set|get|list|rm`, `import PATH|--stdin|--preview|--reviewed PATH|--from bitwarden`,
    `backup OUT`, `restore ARCHIVE --into DIR`, `migrate --from SRC --into
    DST`, `setup --reset --confirm reset` and `team`.
- The Keyspout password cache is on by default for an absolute 15 minutes
  from unlock. Use the page's Password cache setting to choose whole minutes
  from 0 to 1440 or 0 to disable caching; the choice is saved in
  `/Users/keyspout/.keyspout/config.json` as `ui_cache_minutes` and applies to
  the next unlock. The current session keeps its expiry. Lock, expiry or
  service exit clears the password from memory; approval and denial still
  require the explicit confirmation dialog even while the cache is valid.
  When caching is off or expired, vault actions ask for a one-use password in
  the page and do not retain it.

## Sweeping

- `ksp sweep` removes expired token files and terminal CLI review artifacts,
  reports unreadable or undeletable entries and writes the proof that admits
  a share review or approval.
- `setup` and `install` run one sweep.
- Both modes write a per-user launchd agent under the active account's
  `~/Library/LaunchAgents/`.
- Setup loads it without root in the GUI domain when signed in, or the
  per-user Background session otherwise.
- If the load is still refused, setup prints the exact optional
  `sudo launchctl bootstrap gui/<uid> <plist>` command and manual `ksp sweep`
  remains the fallback.
- Review and approval require a successful sweep less than two intervals ago.
  The default interval is one hour, so a proof expires at two hours.
  On a 2.0.0 desktop installation, rerun `/Library/KeyspoutSetup/Setup.command`
  as the bound Operator to restore a missing job. For a CLI-only installation,
  run the command below as the vault owner.

**As the Keyspout app (keyspout):**

```bash
ksp sweep
```

## Day two: Bitwarden

Personal and Protected Keyspout ask for confirmation before copying all
available login passwords. In Protected mode the Operator can read public
names. Use the result counts to check for unchanged items before retrying.
Keep the session in the local service environment.


`ksp import --from bitwarden` needs the `bw` CLI and an unlocked session in
`BW_SESSION`.

**As the Operator:**

```bash
export BW_SESSION=$(bw unlock --raw)
ksp import --from bitwarden
```

- It reads `login.password` from `bw list items --raw`.
- It falls back to `bw get item` only when the list carries no passwords at
  all.
- It records the source as `bitwarden:<id>`.
- It never prints a value and is idempotent like the `.env` import.
- A name with invalid characters is sanitized.
- A collision in one import gets an id suffix.
- The JSON report lists the imported names.

In Protected mode:

- Run the import as the Keyspout app (`keyspout`).
- Use a Keyspout-owned, executable `bw` path that the Operator account cannot
  modify; untrusted shims are refused.
- The child receives `BW_SESSION` and basic system values only.
- `KSP_PASSPHRASE` and other inherited credentials are cleared.
- Measured on a 1308-item Personal vault: 1242 imported, 66 skipped, 60
  seconds.

## Not in this release

- `ksp team join <name>` and `--team` for a team on a shared Valkey store.
- Team commands return the CLI's refusal sentence in both modes.

## Scripted use

**Personal mode, as the Operator:**

```bash
export KSP_PASSPHRASE='...'      # never the value in argv
ksp --json secret list
ksp --json share API_KEY --with cursor --for 30m --uses 3
```

**Protected mode, as the Keyspout app (keyspout):**

```bash
export KSP_PASSPHRASE='...'
ksp --json secret list
```

**Protected mode, as the Operator (myuser):**

```bash
ksp --json share catalog
ksp --json agent enroll build
ksp --json agent list
ksp --json share request API_KEY --agent build --for 1h --uses 2
ksp --json share requests-own
ksp --json share status REQUEST_ID --agent build
ksp --json share fetch REQUEST_ID --agent build
```

- `KSP_PASSPHRASE` exists for scripts and tests. It is never printed.
- In Protected mode, Keyspout-side commands must run as the Keyspout app
  (`keyspout`).
- The Operator never receives the vault password. Its account can run
  `status`, `agent enroll`, `agent list`, `share catalog`, `share request`,
  `share status`, `share requests-own`, `share fetch` and `run`; it cannot read
  secrets, import, run a direct share or sweep.
- Interactive CLI sharing review, approval and denial read `/dev/tty`; they
  do not accept `KSP_PASSPHRASE` or another piped password. When the
  account-local Keyspout UI service spawned the process, the password comes
  from the inherited-descriptor channel instead (ADR 0031).
- `ksp install --yes` confirms a scripted install and `--confirm yes` is the
  typed reviewed confirmation. Without one of them, a non-interactive run
  refuses before changing anything.

## Share with a local Personal agent

For an old agent, run `ksp agent migrate-key cursor` under the vault owner account. The command verifies the key and moves it to `$KSP_HOME/agents/cursor/recipient.key`. The default root is `~/.keyspout`. Run the same command after an interruption. If both files exist, keep both private and resolve the conflict from a verified backup. To roll back, stop writers and move the verified file back to `agents/cursor.key` only if that path is empty.

Mount only the cursor directory read-only under the child's private store at `agents/cursor/`. Give the child a writable private token directory for its use counter. Set KSP_HOME to the child's store and unset KSP_PASSPHRASE. Run `ksp run --agent cursor --token ./sample.ksp -- your-command`. A process with unrestricted access to the owner's account can still read sibling files. A copied token can have its own use counter.

Use `ksp token list` to find the stem. Run `ksp token inspect API_KEY-cursor` or supply an explicit path if two names match. Incomplete CLI commands print help and exit 2. Use `--help` for exit 0.

## Reinstall after a Personal reset

Run `ksp reset --reinstall` from the installed OS binary. Read the verified backup location and type `reset` to approve deletion. Enter a fresh vault password when prompted. Keep the old password for the backup. If installation fails after deletion, run `ksp install` once. Personal `setup --reset` stops after verified backup and deletion. Run `ksp setup` to create the next vault.
