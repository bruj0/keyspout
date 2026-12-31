# Keyspout architecture

What a new developer needs to understand the product as built. Decision
rationale lives in the ADRs under `docs/adr/`; this file describes the code
that exists and the gaps it has.

The [2.0.0 quickstart](quickstart.md) covers setup for each role.
Operator shows catalog counts on Overview. Requests lists public names
and asks the user to select an approved local agent.
A signed request still needs the vault owner’s decision before the agent can
fetch a token.

## 1. The three crates

```
keyspout-cli  -->  keyspout-store  -->  keyspout-core
     |                                      ^
     +--------------------------------------+
```

- **`keyspout-core`** knows nothing about files, terminals, HTTP or JSON
  output. It owns the vault (password to content key), the record (a sealed
  version bound to its identity), the name index (sealed in Personal, plain
  contract helpers for Protected), the agent recipient key pair (X25519),
  the Protected request-signing key (Ed25519), the share token (signed header
  sealed to an agent), the signed Share Request and Share Decision contracts,
  and the protected binding and mode.
- **`keyspout-store`** owns the on-disk layout under `KSP_HOME` (default
  `~/.keyspout`), file permissions, the import ledger and the sweep
  proof. Nothing here does cryptography beyond calling `keyspout-core`.
- **`keyspout-cli`** is the only crate that knows a terminal, an exit code,
  the `ksp` command surface, or the local HTTP UI. The binary is `ksp`
  (crate `keyspout-cli`).

## 2. The vault and the keys

```
password --Argon2id--> KEK --wraps (AEAD, aad = vault id)--> content key (32 B)
content key --AEAD--> every record value and the name index in this vault
content key --seed hash--> Ed25519 issuer signing key (never written)
```

- `vault.json`: vault id, Argon2id salt, wrapped content key. No value.
- Unlock (`Vault::open`) derives the KEK, unwraps the content key in
  memory. It is zeroed on drop.
- Opening the name index or comparing values needs the vault password
  (`KSP_PASSPHRASE` for scripts), so `secret list`, `get` and `rm` and
  `ksp status` when locked follow that rule. A locked status reports
  `secrets: null`.

## 3. The record and the name index

`secrets/names-<scope>.sealed` is the Personal sealed name index: JSON sealed
with the vault content key (ChaCha20-Poly1305), associated data
`keyspout names v1:<vault_id>`. It maps each secret name to a 32-hex opaque
id. A directory listing shows opaque ids only (ADR 0020). In Protected mode
`secrets/names-personal.json` holds the same map as plaintext `0600` metadata
owned by `keyspout` with a `group:everyone allow read` ACL; the `secrets` and
`secrets/personal` directories grant `group:everyone allow list,search`. It is
the one public catalog index, not a second index (ADR 0030); record
directories stay private `0700` and files `0600`.

`secrets/<scope>/<id>/<version>.rec` is JSON: version, created_at, and
`sealed` (ChaCha20-Poly1305 nonce + ciphertext). The AEAD associated data is
the length-prefixed list `[vault_id, scope, name, version]`. The id picks
the directory; the name in the binding authenticates the value. Copying a
blob to another name or version makes it fail to open.

The **value** is what is sealed. An existing store whose directories are
named after secrets migrates on first names access: each valid name
directory becomes a fresh id in the index. A secret added needs an unlock.

## 4. The agent and the token

In Personal mode an agent is an X25519 key pair in `agents/<name>/recipient.key`
(0600) holding the secret and public halves in base64. Protected CLI sharing
uses two key pairs in the Operator home at `~/.keyspout-agents/<agent>/`
(`0700` directory, `0600` `recipient.key` X25519 and `request.key` Ed25519);
only public keys and fingerprints are enrolled into
`agents/<name>.enroll.json` (ADR 0030). Protected sharing never reads a
store-held agent key and keeps both private halves out of the protected
store.

Keyspout reads `agent pending` from the public request tree in
[ADR 0030](adr/0030-serverless-protected-cli-sharing.md). The CLI checks
the owner and access rules before it validates the enrollment. It compares
both public keys with the store. A matching request drops out of the list.
The browser sends the digest of the reviewed enrollment on approval
([ADR 0034](adr/0034-enrollment-review.md)).

A token (`*.ksp`, JSON) holds:

```
header: { version, issuer, issuer_pub, name, recipient, expires_at, uses,
          vault_id?, share_id?, recipient_key_id? }
signature: base64 Ed25519 signature over the header JSON bytes
ephemeral: base64 X25519 public key
sealed: { nonce, ct }   // {"value": "<base64 of the secret>"}
```

To seal: derive the Ed25519 issuer key from the vault content key
(`SHA-256("keyspout issuer signing v1" || content key)`), sign the header
JSON, generate an ephemeral X25519 key, agree the shared secret with the
recipient public key, derive
`key = SHA-256("keyspout token v1" || shared || eph_pub || recipient_pub)`,
and seal with `header` JSON as associated data. To open: the agent verifies
the issuer signature over the header first, then checks the recipient
matches its public key, checks expiry, and decrypts. A modified header
fails with a signature error, not an expiry error (ADR 0021).

```
issuer                          recipient agent
  |  ksp share NAME --with cursor
  |  -- Ed25519 sign header --> header+signature --> AEAD seal value
  v
token file (0600)  --------->  ksp run --token f -- cmd
                                  | verifies signature, recipient, expiry, uses
                                  | opens with agent's secret key
                                  | decrements <token>.uses (or deletes at 0)
                                  +--> child gets env NAME=<value>
```

Use counting: `<token>.uses` holds remaining uses; missing means the
header's full count. The counter is not authenticated (ADR 0007/0021).

In Protected mode the token header also carries the vault id, unique share
id and recipient key id. The token is issued only as an approved signed
Share Decision under `/Users/Shared/keyspout-responses/`; the Operator fetches
it after verifying the decision, and `ksp run --agent` checks the issuer
signature, recipient, vault id, expiry and decision binding before setting
the variable in the child environment. The remaining-use counter lives in
`~/.keyspout-agents/<agent>/counters/` and is cooperative, not an enforced
guarantee.

## 5. The store and the sweep proof

```
$KSP_HOME/
  config.json             saved mode, role, operator_user, agent and interval
  vault.json
  agents/<name>/recipient.key               Personal X25519 agent key pair (0600)
  agents/<name>.enroll.json       Protected public enrollment metadata
  secrets/names-personal.sealed   Personal sealed name index
  secrets/names-personal.json     Protected plaintext name index, public read ACL
  secrets/personal/<32-hex id>/<8-digit-version>.rec
  imports/ledger.json             keyed by <scope>/<id>
  sweeper/schedule.json   { interval_secs, command }
  sweeper/proof.json      { interval_secs, ran_at, removed: [paths] }
  sweeper/sweep.log
  shares/<name>-<agent>.ksp       Personal share token files
  cli-reviews/<request-id>.json   Protected CLI review pins
  cli-decisions/<request-id>.json signed Share Decisions
  cli-state/<request-id>.json     Protected CLI terminal states
```

- `ksp sweep` removes expired Personal `*.ksp` under `shares/` (and their
  `.uses`) and, in Protected mode, expires pending CLI reviews and removes
  terminal CLI review state, then writes the proof with the current time.
- Admission (in `Store::admitted_interval`) requires a schedule and a proof
  younger than `2 x interval_secs`. Personal `share` and Protected review or
  approval call it before issuing a token; `setup` runs the first sweep so
  the proof exists.
- `config.json` (`0600`) is written by `ksp install` and refreshed by setup.
  It remembers `mode`, `role`, `operator_user`, `agent`, `interval_secs`,
  `no_scheduler` and `installed_bin`; `ksp setup` and `ksp migrate` read
  `operator_user` when `KSP_OPERATOR_USER` is unset. It holds no vault
  password, `KSP_PASSPHRASE`, `BW_SESSION`, private agent key or issued token.
- `setup` also writes a launchd user agent at
  `~/Library/LaunchAgents/org.keyspout.sweep.plist` (label
  `org.keyspout.sweep`, `ProgramArguments` `[binary, sweep]`, `StartInterval`
  the interval, `RunAtLoad` true, log `sweeper/sweep.log`). It is skipped
  with `--no-scheduler`, when `KSP_HOME` is set, on a non-macOS target, or
  when `HOME` is unset (ADR 0022). launchd reads it at the next login.
- Team paths: `ksp team ...` and `--team` on `secret`, `import` and `share`
  refuse with the reason that team trust is an open design (ADR 0017).
  Nothing named "team" reads or writes a store today.

**Protected mode** replaces the caller-owned root with a private store
under the Keyspout app `keyspout` (`Store::protected_at`). `$KSP_HOME` is
mode `0711`, the discovery marker `$KSP_HOME/protected.json` is `0644`,
secret-bearing subdirectories are `0700` and data files are `0600`; the
store keeps `binding.json`, the vault and records, the plaintext
`secrets/names-personal.json`, public `agents/<name>.enroll.json` metadata
with the exact public-read ACLs, and private `cli-reviews/`,
`cli-decisions/` and `cli-state/` files. Agent private keys live only under
the Operator home at `~/.keyspout-agents/<agent>/`; the signed exchange
files live under `/Users/Shared/keyspout-requests/` and
`/Users/Shared/keyspout-responses/`. Protected operations validate the whole
tree (Keyspout UID, the modes above, no symlink or special file, and only
those exact public ACLs) before acting, hold `store.lock`, and never repair
unsafe state.
`write_private` writes a unique `O_NOFOLLOW` temporary, fchmods `0600` on
the descriptor, fsyncs data and parent, renames, and cleans a failed
temporary. Protected sweep clears the old proof at start and writes a new
proof only after every CLI review entry succeeds; admission still accepts
only age `2I - 1`. See `docs/protected-mode-architecture.md`, ADR 0026 and
ADR 0030.

## 6. The local service

`ksp ui` discovers the account's role (ADR 0031): Personal, Protected
Operator or Protected Keyspout app. It binds `127.0.0.1:<random>` (or
`--port`), generates a random session token, prints
`http://127.0.0.1:PORT/?t=TOKEN`, and serves only that role's page and
allowlist:

- `GET /` the role's embedded page (`web/dist/index.html` for Personal,
  `web/protected-keyspout.html` for the Protected Keyspout app and
  `web/protected-operator.html` for the Protected Operator, all built from
  the React source under `web/`). Every role also serves the two fixed build
  assets, `GET /assets/app.js` and `GET /assets/app.css`; no other asset
  route exists.
- `POST /api/unlock {password}`: verifies by opening the vault, then keeps
the password (zeroized) for the session. For the Keyspout role the opened
vault id must also match the Protected binding. The Protected Keyspout cache
has an absolute lifetime of 15 minutes by default, configured by the user as
whole minutes from 0 to 1440 (0 disables caching) through `POST /api/cache`
and saved in `config.json` as `ui_cache_minutes`; a change applies to the
next unlock and leaves the current expiry unchanged. `GET /api/session`
reports the lock state, cache preference, expiry and remaining time. With
caching off, unlock verifies but leaves the session locked and a later
`/api/invoke` may carry a one-use password in its body. `POST /api/lock`
clears the password for every role; an expired Keyspout session clears on
read or use. The Operator role has no vault access and unlock refuses with
403.
- `POST /api/invoke {args, stdin?, password?}`: the page's one operation
channel, following the old UI's invoke seam (`invoke.ts`). The service runs
this binary with `--json` and the same command words, `stdin` for values,
and the password on an inherited descriptor (descriptor `3`, marker
`KSP_UI_PASSWORD_FD=3`, never argv or environment); the child reads and
closes it at startup before spawning anything. It returns `{ok, exit,
document, stdout, stderr}`; a refusal is data, rendered verbatim.
- Only Protected Keyspout can invoke `pick-recovery archive|folder|backup`.
The native dialog returns a path or cancellation. It takes no browser-supplied
script or path. The CLI still checks the paths when the user confirms.
- The allowlist on `invoke` is per role. Personal keeps `status`, `sweep`,
`setup` (before setup, or `setup --reset --confirm reset`), `secret
set|get|list|rm`, `import PATH`, `import --stdin`, `import --preview
PATH|--stdin`, `import --reviewed PATH` or `import --from bitwarden`, `token list|inspect PATH`,
`agent add|list|rm`, `share NAME --with ... [--for] [--uses] [--out]`,
`revoke PATH`, `run --token PATH [--agent NAME] -- COMMAND...`, and the `team`
verbs. `token` returns header metadata only and never opens a sealed value;
preview parses names without a vault or password. Protected Operator
accepts `status`, `share catalog`, `share request|status|fetch`,
`share requests-own [--agent NAME]`, `agent enroll|list`, `run` and `team`.
Protected Keyspout accepts `status`, `share requests|review|approve|deny`,
`agent list|approve|rm`, `secret`, `import`, `sweep`, `backup`, `restore`,
`migrate`, `setup --reset --confirm reset` and `team`. `ui` and
unknown shapes refuse with exit 2 for every role. A locked Keyspout or
Personal session refuses vault operations with the locked sentence before
the CLI is spawned; Operator has no vault password state.
- Personal and Protected Keyspout compare the ordered names from a path
  preview with the keys in the map parsed for commit. The input file supplies
  the current values. Passwords still travel through the existing role
  channel. Bitwarden requires separate confirmation in the browser. See
  [ADR 0033](adr/0033-protected-ux.md).
- There is no cross-account endpoint: each account starts its own foreground
  service and no daemon, login item or automatic launch exists. The signed
  CLI sharing workflow remains available in the terminal for both roles.

Every request needs the exact loopback `Host: 127.0.0.1:PORT`; every `/api`
call needs `Authorization: Bearer <token>` and, when an `Origin` header is
present, exactly `http://127.0.0.1:PORT`. A foreign Host or Origin is refused
(403) and another account without the token receives 401. The page holds no
key and reads no file. The Personal page is a React 19 + Vite + shadcn +
Tailwind build from `web/` (ADR 0024 amendment; `cd web && npm run build`
writes the committed fixed-name `dist/` files), using the accepted master
shell (top bar, responsive sidebar, page frame, cards, tables and forms),
with one panel per CLI task; the end-to-end test
`crates/keyspout-cli/tests/ui.rs` drives every allowed operation.
The Personal, Protected Keyspout and Protected Operator page responses all
carry the same Content-Security-Policy (`default-src 'none'`, `script-src
'self'`, `style-src 'self' 'unsafe-inline'`, `connect-src 'self'`,
`frame-ancestors 'none'`), `Cache-Control: no-store`, `nosniff` and
`no-referrer`. There is no runtime CDN or external font request. `ksp ui`
opens the URL in the default browser on macOS unless `--no-browser` is passed
or `--json` is used.

## 7. The user workflow

**Protected mode (optional, macOS):** install the single OS-level `ksp`
binary once as an administrator at `/usr/local/bin/ksp` (Homebrew's default
is `/opt/homebrew/bin/ksp` on Apple Silicon or `/usr/local/bin/ksp` on
Intel), owned by root or an administrator that is neither account. Then
create two Standard accounts in System Settings: `keyspout` (the Keyspout
app) and `myuser` (the Operator). Sign in as `keyspout` and run `ksp install
--operator myuser`. It detects the Protected Keyspout app role, shows the
changes, asks for confirmation, writes `/Users/keyspout/.keyspout/config.json`
and runs Protected setup. The Operator signs in after the marker exists and
runs `ksp install`; it writes the Operator's config and creates no vault.
Neither `ksp install` copies the binary; both accounts run the one OS-level
binary. Setup validates both accounts, the private home and the OS-level
binary, writes a non-secret resumable journal, creates the vault and first
sweep, writes `binding.json` and `$KSP_HOME/protected.json`, writes a user
LaunchAgent under `$KSP_HOME`'s account home and loads it without root: it
bootstraps into `gui/<uid>` for a signed-in GUI account, or into the per-user
`user/<uid>` Background session when that domain is unavailable (the job
declares both `Aqua` and `Background` session types). It creates no agent key.
If launchd still refuses, setup prints the exact optional
`sudo launchctl bootstrap gui/<uid> <plist>` command and manual `ksp sweep`
remains supported. Setup never switches accounts with `su`; when the Operator
account needs configuration it prints that the Operator signs in and runs
`ksp install`. No `ksp` command asks for or uses an OS
administrator. The Operator runs `ksp status` and the signed CLI workflow:
enroll an agent and create a signed request (`ksp agent enroll`,
`ksp share request`), then poll, fetch and run it (`ksp share status`,
`ksp share fetch`, `ksp run --token PATH --agent NAME -- cmd`). `keyspout`
approves the public enrollment, lists and pins the request (`ksp agent
approve`, `ksp share requests`, `ksp share review`) and signs approval or
denial after entering the vault password (`ksp share approve`,
`ksp share deny`). Either account may start its own foreground role page with
`ksp ui`; no daemon, auto-launched listener or account switch exists, and the
human switches accounts explicitly. `ksp setup --reset` backs up and deletes
the vault in either mode and stops there; it never reinstalls a vault, so
`ksp setup` installs the next one. `ksp
backup`, `restore`, `migrate` and the signed sharing workflow are documented
in the quickstart and ADRs 0026, 0027, 0028, 0029 and 0030.

**First run (Personal):**

```
$ ksp install
Detected mode: Personal
Account: you
OS-level ksp: /usr/local/bin/ksp
Write configuration: /Users/you/.keyspout/config.json
Personal mode: this OS account and its Operator Agents share the vault; protection depends on the vault password.
Run setup: vault at /Users/you/.keyspout, agent 'cursor', sweep every 3600s with a launchd user job
Type yes to install; press Enter to cancel: yes
Using the OS-level ksp binary at /usr/local/bin/ksp
Configuration written at /Users/you/.keyspout/config.json
Done. Sweeper scheduled and first sweep complete.
Sweep job installed at /Users/you/Library/LaunchAgents/org.keyspout.sweep.plist. It runs `ksp sweep` every 3600s.
Your vault is at /Users/you/.keyspout
Next: ksp import ./path/to/.env
```

The first agent is `cursor`; pass `--agent NAME` to use another name.

**Day one:**

```
$ ksp import ./my-project/.env
Imported 2 of 2 name(s) from env:.env; 0 unchanged.
$ ksp secret list
$ ksp share API_KEY --with cursor --for 1h
Token: ~/.keyspout/shares/API_KEY-cursor.ksp
$ ksp run --token ~/.keyspout/shares/API_KEY-cursor.ksp -- sh -c 'echo "$API_KEY"'
```

**Refusals the user can meet:**

- A share with a missing or stale proof: names `ksp sweep`.
- A share with a token for another agent: "this agent cannot open the
  token: it is addressed to another key".
- An expired token: "the token has expired".
- A spent token: the file is gone; "could not read".
- A locked `secret list`: the refusal names the password or `KSP_PASSPHRASE`.
- `ksp team ...` or `--team`: "not in this release" with the reason.

**Day two:** `ksp import --from bitwarden` requires `BW_SESSION` and the
`bw` CLI. `bw list items --raw` carries `login.password`, so the import reads
it from the list once and records the source as `bitwarden:<id>`; only a
list with no passwords at all falls back to `bw get item <id>`. It never
prints a value. Measured on the Operator's real vault (1308 items, 1242 with
a password): 1242 imported, 66 skipped, 60 seconds (ADR 0023).

## 8. Invariants a change must not break

1. A record opens only under the exact (vault, scope, name, version) binding.
2. A token opens only for the agent whose public key is in its header, and
   only before its expiry.
3. No secret value appears in argv, a listing, an error message, or the
   audit/log output. The child's environment is the one delivery exception.
4. A share requires an admitted sweep proof.
5. Deletion is best effort and is never described as erasure.
6. The vault password never reaches argv.
7. A token header must carry a valid issuer signature before any other
   check runs.
8. Guest lab fixtures and sessions stay in the guest: no master password,
   `BW_SESSION`, fixture value or lab CA key appears in host argv, a log, a
   report or a commit. The loopback lab trusts its CA only through
   `NODE_EXTRA_CA_CERTS` (ADR 0025).

## 9. Known gaps (honest list)

- **The use counter is not signed and Protected offline use is best effort**;
the account holder can reset it, and a copied token plus the agent's private
key can decrypt without the protected store. Protected CLI revocation cannot
recall a copy; rotate the upstream credential after suspected disclosure.
- **The issuer key is not rotated**; changing the vault content key would
  orphan existing tokens, and no rotation exists.
- **The sweep job loads in the user domain**: setup attempts
  `launchctl bootstrap gui/<uid>` without root and falls back to
  `user/<uid>` with a Background session when no GUI login exists; if the OS
  still refuses it prints the exact optional `sudo` command and manual
  `ksp sweep` remains the fallback. The job runs the OS-level binary path. A
  configured job is not proof a sweep ran.
- **Protected mode** is implemented and verified (ADR 0026, account and
  installation decisions in ADR 0027, serverless CLI sharing in ADR 0030):
  the Operator cannot read the vault or private records, every share request
  requires one explicit keyspout review and decision, and
  backup/restore/migration preserve the vault while issued tokens stay dead.
  Secret names and enrolled public keys are public metadata; agent private
  keys for CLI sharing live in the Operator home. Offline use limits and
  revocation are best effort. Protected mode does not isolate Operator
  Agents sharing one Operator account; separate OS accounts or VMs remain
  required for that boundary. See
  [Protected mode architecture](protected-mode-architecture.md) for the key
  and process boundaries.
- **Teams** are refused (ADR 0017).
- **Bitwarden real-server import** has an automated loopback E2E in the
  macOS guest: `scripts/ksp-guest-import-e2e.sh` runs the pinned Vaultwarden
  1.37.5 lab, the real `bw` 2026.11.2 CLI and both the CLI and UI import
  paths (ADR 0025). The 2026-12-17 operator real-vault measurement (1242
  imported, 66 skipped, 60 seconds) stays in ADR 0023. Host CI still uses
  the fake `bw` script because GitHub runners have no `tart` guest.
- **No Homebrew formula** in this tree yet; CI is in `.github/workflows/ci.yml`.
- **The UI** uses the accepted React 19 + Vite + shadcn + Tailwind shell and
  theme tokens under `web/` (ADR 0024 amendment). Every implemented Personal,
  Protected Operator and Protected Keyspout operation is reachable through
  `/api/invoke`, including token metadata, stdin/preview import, typed reset
  confirmation and explicit recovery/approval dialogs; the pages send strict
  CSP headers and the service opens the browser.

## 10. Glossary

The canonical cross-crate vocabulary lives in [`CONTEXT.md`](../CONTEXT.md);
crate-local vocabulary lives in [`crates/keyspout-core/CONTEXT.md`](../crates/keyspout-core/CONTEXT.md),
[`crates/keyspout-store/CONTEXT.md`](../crates/keyspout-store/CONTEXT.md) and
[`crates/keyspout-cli/CONTEXT.md`](../crates/keyspout-cli/CONTEXT.md), mapped
by [`CONTEXT-MAP.md`](../CONTEXT-MAP.md). The table below maps the common
words to code; when a context and the code disagree, the owning context
wins.

| Word the user sees | Meaning in code |
|---|---|
| vault | `VaultFile` + content key; Personal `names-personal.sealed` or Protected `names-personal.json` index |
| secret / name | name index entry mapping to an opaque id; bound in the AAD |
| version | one `*.rec` file under `secrets/<scope>/<id>/` |
| agent | Personal `agents/<name>/recipient.key`; Protected public enrollment in `agents/<name>.enroll.json` with private keys in `~/.keyspout-agents/<agent>/` |
| share | Personal `ksp share` writes a signed `.ksp` token sealed to one agent; Protected uses a signed request/decision (ADR 0030) |
| share request | agent-signed file under `/Users/Shared/keyspout-requests/` |
| share decision | issuer-signed approval, denial or expiry file under `/Users/Shared/keyspout-responses/` |
| catalog | `ksp share catalog`; public names and enrollment fingerprints, never values |
| token | the `.ksp` JSON file; signed header opens only for the named agent until expiry |
| sweep | removes expired Personal `.ksp` under `shares/` and Protected CLI review state; writes the proof |
| sweep job | launchd user agent `org.keyspout.sweep`; configuration, not evidence |
| install | `ksp install`; detects the mode, uses the OS-level binary, writes `config.json` and runs setup |
| configuration | `$KSP_HOME/config.json`; remembered mode, role, Operator account and install choices |
| proof | `sweeper/proof.json`, an admitted interval's evidence |
| scope | `personal` today; a team name later |
| team | not in this release |


## Optional macOS desktop apps

[Keyspout Operator and Vault](../desktop/macos/README.md) run on the same
console. Operator starts a local role process. Vault authenticates the
on-demand XPC helper, which macOS runs as `keyspout`. Both reuse the Rust role
dispatcher over private pipes. The helper validates the console UID and audit
session. The client sends an empty greeting before relying on peer
authentication. The install pins locally signed executables under administrator
control. See [the launchers plan](plans/2026-12-30-macos-launchers.md) for the
shared-desktop trust assumption and test findings.

See the [desktop implementation guide](desktop-architecture.md) for role routing, account checks and native controls.
