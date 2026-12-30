# Protected mode architecture

[Website](https://bruj0.net/keyspout/) · [Documentation](https://bruj0.net/keyspout/docs/) · [Homebrew](https://bruj0.net/keyspout/docs/#binary) · [Guide](https://bruj0.net/keyspout/docs/#protected-cli)

**Implemented and verified 2026-12-18 (ADR 0026), using serverless CLI
sharing (ADR 0030).** Protected mode separates the vault from the macOS
account that runs Operator Agents. It does not separate Operator Agents that
share that account. The agent holds its own X25519 recipient and Ed25519
request-signing private keys under the Operator home, enrolls only public
keys, and uses signed files and short-lived commands; `keyspout` never
receives those private keys. There is no resident Protected daemon,
cross-account listener or implicit account switch. Since ADR 0031 each
account may start its own foreground, role-scoped `ksp ui` page; it reaches
only that role's commands and never proxies to the other account.

See the [implementation plan](plans/archive/2026-12-18-protected-mode.md) for
decisions and release checks. [ADR 0011](adr/0011-personal-default.md)
keeps Personal mode as the default.

## What moving the vault protects

Both modes use Argon2id to derive a key from the vault password. That key
unwraps the content key. Authenticated encryption protects record values
and the name index. Each record belongs to a specific vault, scope, name
and version. The vault also derives the issuer signing key. An agent needs
none of these keys.

Encryption does not prevent deletion or replacement with an older valid
copy. An Operator Agent with ordinary file access in Personal mode can copy the
wrapped key for offline password guessing. It can change the sweep proof
or use counter without knowing the vault password. Moving the store blocks
those direct accesses, even if an Operator Agent follows instructions from
an untrusted page. It does not protect earlier copies or the Operator's
other files.

| Resource | Personal today | Protected mode |
|---|---|---|
| Vault, records, name index and import ledger | The Operator's account owns the files | The Keyspout app `keyspout` owns a private store under its home |
| Agent key pairs | The Operator's account can read every key file | Agent keys stay private in the Operator home (`~/.keyspout-agents/<agent>/`); only public keys and fingerprints enroll in the protected store |
| Secret names and catalog | Local sealed index or directories reveal names | Protected keeps secret names readable as public metadata in `secrets/names-personal.json` |
| Tokens and remaining uses | Local files; default filenames and headers reveal names | CLI sharing copies a recipient-sealed token locally after signed approval; uses and revocation are best-effort cooperative limits |
| Schedule and proof | User LaunchAgent and user-owned proof | Trusted user LaunchAgent runs as `keyspout` without a vault password; a manual `ksp sweep` fallback exists |
| Requested command | Runs as the caller | Runs only as an Operator Agent, never as `keyspout` or root |

The Operator reaches Protected mode through the signed-file CLI workflow.
The human changes accounts explicitly: the Operator enrolls the agent and
signs a request, the Keyspout app reviews and decides, and the Operator
fetches and runs the approved token. There is no `su`, `sudo`, `doas` or
passwordless account switch. The vault password opens the vault; resetting
one does not recover the other. Setup runs as the Keyspout app and needs no
OS administrator account or `sudo`. Root, unrestricted `sudo` and
compromise of `keyspout` are outside this model.

### Storage by account

Each branch means **contains**, not a transfer. Paths under the protected
home show the implemented layout. The Operator's account keeps no local
copy of the vault or store-held private keys. It can read the `0644`
discovery marker `$KSP_HOME/protected.json`, the plaintext name index and
approved public enrollments through their exact ACLs, while its own agent
private keys live under `~/.keyspout-agents/`. The diagram shows the vault and
protected store under the Keyspout app account and the Operator-side private
keys and signed exchange files.

![On one host, Operator Agents share the Operator workspace. The Keyspout app account holds the vault, sealed records, import ledger, public enrollments and sweep state.](diagrams/protected-storage.png)

[Open the interactive storage tree](diagrams/protected-storage.html) | [Archify source](diagrams/protected-storage.json)

The approved value crosses into the Operator account in memory.
Keyspout does not save it in the workspace, but the child can copy it there.

## Serverless CLI sharing (ADR 0030)

- The Keyspout app stores the name-to-id map at
  `secrets/names-personal.json` with a public read ACL. Names are visible;
  record directories, records and values are not.
- An Operator Agent enrolls public keys from `~/.keyspout-agents/<agent>/`.
  The private keys never enter the protected store or an exchange file.
- The Operator writes a signed Share Request under
  `/Users/Shared/keyspout-requests/`; `keyspout` reviews the public enrollment,
  pins the exact Record and writes a signed Share Decision and token only
  after approval under `/Users/Shared/keyspout-responses/`. A denial writes a
  signed decision with no token.
- `ksp share status` and `ksp share fetch` verify the signatures and binding
  before copying a token; `ksp run --agent` opens the token with the agent's
  X25519 key and sets the variable only in the child environment.
- No daemon, detached worker, implicit account switch, `su`, `sudo` or
  `doas` is part of this workflow. The Operator changes accounts explicitly;
  the Keyspout app holds the vault. `ksp ui` is a separate, explicitly
  started foreground role service (ADR 0031); sharing commands never start
  it and nothing cross-account runs there.
- Offline use limits and revocation are cooperative and best effort. A copied
  token plus the private key decrypts without the protected store or the local
  counter; expiry and signature checks still apply. Rotate the upstream
  credential after suspected disclosure. Same-UID agents remain within one
  Operator boundary.

## How an agent uses its private key

### Personal mode today

`ksp agent add` creates an X25519 key pair. `agents/<name>.key` contains
both halves in Base64, **not encrypted**. Mode `0600` excludes other OS
users, not processes with the Operator's user ID (UID).

`ksp run` reads the token. If the caller supplies `--agent`, it opens
that key file. Otherwise it finds the key whose public half matches the
recipient. It verifies the header, checks the recipient and expiry, opens
the token and spends a use. It sets the secret in the child's environment.
The child does not need the key, but it can read the file under the same UID.

The vault password is not required to open an existing share. A copy of
the token and matching private key is enough to decrypt the value outside
Keyspout. The CLI's expiry and use limits cannot govern that copy.

Source: [agent keys](../crates/keyspout-core/src/agent.rs),
[token verification](../crates/keyspout-core/src/token.rs) and
[share delivery](../crates/keyspout-cli/src/share.rs).

### Protected mode

The Protected workflow uses signed files and four short-lived commands. There
is no resident review surface or account switch. Each account may also open
its own foreground role page with `ksp ui` (ADR 0031).

1. **Enroll.** The Operator runs `ksp agent enroll <agent>`, which creates
   `~/.keyspout-agents/<agent>/recipient.key` (X25519) and `request.key`
   (Ed25519), both `0600`, and writes a public-only enrollment request under
   `/Users/Shared/keyspout-requests/<agent>/enroll.json`. The Keyspout app
   runs `ksp agent approve <agent>` to validate the public keys and write
   `agents/<agent>.enroll.json` with the public-read ACL. The private halves
   never leave the Operator home.
2. **Request.** The Operator runs `ksp share request NAME --agent AGENT` to
   sign a Share Request carrying the request id, nonce, requested secret name,
   agent public keys and fingerprints, expiry and uses. The request file
   contains no token and no secret value. `ksp share catalog` lists public
   names and approved fingerprints from any local account.
3. **Review.** The Keyspout app runs `ksp share requests` to list pending
   requests and `ksp share review REQUEST_ID` to unlock the vault from
   `/dev/tty` (or the inherited-descriptor channel when the account-local
   Keyspout UI service spawned it, ADR 0031) and pin the exact Record
   version, sealed digest, recipient, expiry, uses and sweep interval in
   `cli-reviews/`. A changed request or newer Record needs a new review.
4. **Approve or deny.** `ksp share approve REQUEST_ID` re-prompts for the
   vault password, revalidates the pinned Record and sweep state under the
   store lock, seals a token to the enrolled recipient and writes
   `decision.json` plus `token.ksp` under
   `/Users/Shared/keyspout-responses/<agent>/<request-id>/`. A wrong password,
   changed Record, missing terminal, timeout or cancelled prompt writes no
   token. `ksp share deny REQUEST_ID` requires the same password and writes a
   signed denial with no token.
5. **Fetch and open.** The Operator runs `ksp share status` and `ksp share
   fetch REQUEST_ID --agent AGENT`, which verify the issuer signature,
   request digest, Share Reference and token binding before copying the
   decision and token idempotently into
   `~/.keyspout-agents/<agent>/requests/<request-id>/`. `ksp run --token
   PATH --agent AGENT -- COMMAND...` verifies the same bindings, recipient,
   vault id, expiry and uses, clears `KSP_*` and `BW_SESSION`, and places the
   value only in the child's environment. The counter under the agent's
   private directory is cooperative, not enforcement.
6. **Retire.** Removing an enrollment prevents new approvals but does not
   revoke a token already fetched. A copied token plus the agent's private
   key decrypts offline; expiry and signatures still apply. Delete local
   copies on a best-effort basis and rotate the upstream credential after
   suspected disclosure.

The recipient key identifies which key can open a token, not which process
requested it. The signed request binds the agent's public enrollment to the
request, and `keyspout` holds no Operator private keys.

### Operator review process

The Keyspout app owns one terminal review path. The review record pins the
authorized object; it never contains a secret value.

A CLI review contains:

- `request_id`, review id and request digest, state (`pending`, `approved`,
  `denied`, `expired`), creation and expiry times, and the decision time.
- Secret name, recipient agent name, public key id and fingerprint, expiry,
  uses and sweep interval.
- The exact Record version and sealed digest pinned during `ksp share review`.

`ksp share review`, `ksp share approve` and `ksp share deny` read the vault
password from `/dev/tty` and refuse argv, environment, piped stdin and file
input. When the account-local Keyspout UI service spawned the process, the
password arrives on the inherited-descriptor channel instead, never in
argv, environment, stdin, a file, a log or a report (ADR 0031). That UI may
keep the password zeroized in service memory for an absolute lifetime: 15
minutes by default, configured by the Keyspout user as whole minutes from 0
to 1440 (0 disables), saved only as the non-secret `ui_cache_minutes`
setting and applied to the next unlock. Lock, expiry and service exit clear
it. The page always shows the approval or denial confirmation with the
exact pinned fields; a valid cached password authenticates the confirmed
action, and otherwise the password is required for that action and is not
retained. Reviewing prints the exact pinned fields and writes no token.
Approval
binds to the request digest, review id and pinned Record version; a changed
request or newer latest Record writes no token. The first valid approval or
denial wins; later decisions refuse. A timeout, missing terminal,
cancellation or non-approval releases nothing, and a pending request waits
for its declared expiry unless explicitly denied. There is no approval flag,
unattended option or implicit account switch.

## Can agent B get agent A's secret?

Suppose a build agent needs a registry credential and a review agent does
not. Both run as the same user. The review agent must not gain access by
supplying the build agent's name or share reference. Denying that request
does not protect a credential the build agent later writes to a shared
workspace, log or cache.

| Option | What it prevents | Limits and costs |
|---|---|---|
| Protected store plus signed CLI review | Blocks direct key reads and unapproved requests through Keyspout | Requires attendance. Same-UID Operator Agents can reach the Operator's private keys and fetched tokens; treat delivery as disclosure to the shared account. |
| Operation-only service | A trusted service fetches one approved artifact. Neither agent receives the registry credential. | Restrict destination, operation and response. Without independent authorization, B could still request A's action. |
| Separate standard macOS accounts per agent | The OS distinguishes callers. Bind the authenticated peer UID to the enrolled recipient and deliver directly into that account. | Requires separate workspaces and no shared writable launch scripts, logs or credentials. The Operator Agent launcher must not receive the value first. |
| Dedicated VM per agent | Separates processes, memory and files across guests. Bind each guest to its own enrolled identity. | Requires VM management and a trusted delivery channel. Shared mounts or shared credentials can undo isolation. |
| OS-enforced sandbox with verified app identity | Can restrict access to other processes, files and services while retaining one login | Must cover descendants, plugins, debugging and alternate launch paths. Two agents in the same editor may share one app identity. Require proof on macOS. |

Separate key files, encrypted keys with a common unlock session, different
`KSP_HOME` values and self-reported agent names do not distinguish two
processes under one UID. A non-exportable key helps only if the OS also
restricts who can ask to use it. Short-lived, narrowly scoped upstream
credentials reduce the harm of disclosure but do not identify the caller.

**Recommendation:** keep the shared account for attended use when the
Operator accepts disclosure to that account. If the agent only needs an
action, prefer an operation-only service with separate approval. If agents
must receive different plaintext secrets unattended, use distinct OS
accounts or VMs and authorize the actual execution identity. Those options
change RW-2's scope and require a separate decision.

## Cleanup and recovery

Protected-mode review uses the signed-file CLI workflow and, optionally, the
account-local role pages started explicitly with `ksp ui` (ADR 0031). No
resident service or cross-account listener exists; each role page reaches
only its own allowlist.

The sweep job expires pending CLI reviews, removes terminal CLI review state
and writes a proof. A configured job does not prove a sweep ran. Check expiry
on each token even if cleanup is late. Setup writes a user LaunchAgent under
the active account home and loads it without root in `gui/<uid>` or, when
that domain has no GUI login, in the `user/<uid>` Background session; if
launchd still refuses, the printed optional
`sudo launchctl bootstrap gui/<uid> <plist>` command or manual `ksp sweep`
is the supported fallback. Setup never switches accounts with `su`. Keep the OS-level
`ksp` executable owned by root or an administrator that is neither the
Keyspout app nor the Operator, with safe ancestors and no group or other
write permission.

Encrypt and authenticate backups separately. A raw store copy can include
private keys and issued tokens. Backup writes only to a fresh destination and
refuses an existing path, symlink or non-directory parent; restore validates
the archive path and size before asking for the vault password. The
recommended restore recovers vault data but not active tokens; restore and
migration report `staged` and `cutover_complete: false`, and Keyspout status
keeps a `staged_migration` marker until setup adopts the copy. Re-enroll agents
and issue new signed requests. No restore can invalidate a value already copied
by an agent. Reset requires the typed `reset` phrase, writes and verifies a
full backup first, preserves configuration and backups, stops without
reinstalling a vault, and reports `reset_complete`; the Keyspout page shows the
verified backup path and staged/incomplete state directly.