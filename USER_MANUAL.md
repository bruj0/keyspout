- [Keyspout User Manual - protect your machine from credential exposure](#keyspout-user-manual-protect-your-machine-from-credential-exposure)
  - [Where to start](#where-to-start)
  - [0. The problem, the promises, the words](#0-the-problem-the-promises-the-words)
    - [0.1 The problem: where credentials leak](#01-the-problem-where-credentials-leak)
    - [0.2 What Keyspout promises - and what it does not](#02-what-keyspout-promises-and-what-it-does-not)
    - [0.3 Words you will meet](#03-words-you-will-meet)
  - [1. Set up in one command with `ksp-op`](#1-set-up-in-one-command-with-ksp-op)
  - [2. Bring your current credentials in - from a file](#2-bring-your-current-credentials-in-from-a-file)
  - [3. Store, read and erase your secrets](#3-store-read-and-erase-your-secrets)
  - [4. Give an agent a secret, and let it use it](#4-give-an-agent-a-secret-and-let-it-use-it)
  - [5. Manage your agents](#5-manage-your-agents)
  - [6. Bring credentials in - from an external manager](#6-bring-credentials-in-from-an-external-manager)
  - [7. One account instead of two, what actually changes](#7-one-account-instead-of-two-what-actually-changes)
  - [8. Set up by hand, without `ksp-op`](#8-set-up-by-hand-without-ksp-op)
  - [9. Administrate](#9-administrate)
    - [9.1 First init](#91-first-init)
    - [9.2 The admin's own secrets](#92-the-admins-own-secrets)
    - [9.3 Enrolling users](#93-enrolling-users)
    - [9.4 Enrolling agents](#94-enrolling-agents)
    - [9.5 Sharing secrets with users and agents](#95-sharing-secrets-with-users-and-agents)
    - [9.6 The sweeper, and admin hygiene](#96-the-sweeper-and-admin-hygiene)
  - [10. Reference](#10-reference)
  - [Exit codes](#exit-codes)
  - [Where your state lives](#where-your-state-lives)
  - [Reading the audit log](#reading-the-audit-log)
    - [The shape of the JSON output, and how to bound the read](#the-shape-of-the-json-output-and-how-to-bound-the-read)
  - [If `status` reports a drifted root](#if-status-reports-a-drifted-root)
  - [Rules this build will not bend](#rules-this-build-will-not-bend)
  - [Where you are now](#where-you-are-now)
  - [Where Linux differs](#where-linux-differs)
    - [1. The scheduler the default names](#1-the-scheduler-the-default-names)
    - [2. The requirement level `ksp init` writes](#2-the-requirement-level-ksp-init-writes)
    - [3. What each platform cannot prove](#3-what-each-platform-cannot-prove)
    - [4. The shell](#4-the-shell)
    - [5. Creating the `keyspout` account](#5-creating-the-keyspout-account)
    - [6. The group the two accounts share](#6-the-group-the-two-accounts-share)
  - [Install](#install)
    - [macOS](#macos)
    - [Linux](#linux)
    - [Verify the install](#verify-the-install)
    - [Any platform, with Rust](#any-platform-with-rust)
    - [Agent skills](#agent-skills)
    - [Build from source](#build-from-source)
  - [Going further](#going-further)
- [The original walkthrough](#the-original-walkthrough)
- [Quickstart - macOS and Linux](#quickstart-macos-and-linux)
  - [Two ways through this](#two-ways-through-this)
  - [What you are building](#what-you-are-building)
  - [Before you start](#before-you-start)
  - [1. Create the two accounts](#1-create-the-two-accounts)
  - [2. Configure the host](#2-configure-the-host)
    - [Where the store goes - and why you set no variable](#where-the-store-goes-and-why-you-set-no-variable)
  - [3. Initialise the deployment](#3-initialise-the-deployment)
  - [4. Enrol the user](#4-enrol-the-user)
  - [5. Set up the sweeper](#5-set-up-the-sweeper)
    - [Or let the user run her own sweep](#or-let-the-user-run-her-own-sweep)
  - [The two commands that still need a file](#the-two-commands-that-still-need-a-file)
  - [6. Enrol the agent and store a secret](#6-enrol-the-agent-and-store-a-secret)
  - [7. Share it and run it](#7-share-it-and-run-it)
  - [8. Deliver through a signed grant, with no copy](#8-deliver-through-a-signed-grant-with-no-copy)
  - [Everything else that does work](#everything-else-that-does-work)

This manual is written for one specific person. Someone with **no cryptography
knowledge** whose real problem is **credential exposure** on their own machine:
API keys sitting in `.env` files inside a repository, passwords in shell
history, tokens visible in `ps` output because a script took them as
arguments, secrets pasted into a chat with an AI agent and stored in its
transcript.

Keyspout is the tool for that person. It stores credentials sealed, hands one
to a child process on demand without putting it in a command line, deletes it
on a schedule the tool has proven it keeps, and records who did what.

If you want a deployment working in the next ten minutes, read
[`QUICKSTART.md`](QUICKSTART.md) first and come back here when something
refuses. This manual is the reference: every command, what it expects to see,
and what a refusal means. **The commands are the same on macOS and Linux.**
Where the two differ it is marked with a **Linux** note and collected in
[Where Linux differs](#where-linux-differs). Outputs are verbatim except where
a key, fingerprint or path is elided as `…`. The reasoning behind each rule is
in [`docs/keyspout-design-spec.md`](docs/keyspout-design-spec.md), not here.

# Keyspout User Manual - protect your machine from credential exposure
## Where to start

| If you want to… | Go to |
|---|---|
| Understand the problem and the words | [Chapter 0](#0-the-problem-the-promises-the-words) |
| Set up a machine, one command | [Set up with ksp-op](#1-set-up-in-one-command-with-ksp-op) |
| Move your current `.env` into the sealed store | [Import from a file](#2-bring-your-current-credentials-in-from-a-file) |
| Store, read and erase a secret today | [Store, read and erase your secrets](#3-store-read-and-erase-your-secrets) |
| Give an agent a secret and let it run | [Give an agent a secret](#4-give-an-agent-a-secret-and-let-it-use-it) |
| Make, inspect or rotate an agent | [Manage your agents](#5-manage-your-agents) |
| Pull from Bitwarden or another manager | [Import through an adapter](#6-bring-credentials-in-from-an-external-manager) |
| Run on one account, not two | [One account instead of two](#7-one-account-instead-of-two-what-actually-changes) |
| Set up without ksp-op at all | [Set up by hand](#8-set-up-by-hand-without-ksp-op) |
| Administer: users, policies, sweeps | [Administrate](#9-administrate) |
| Exit codes, where state lives, install | [Reference](#10-reference) |

Each chapter that presents commands opens with a **Setup for this section**
box: the commands that bring a fresh machine to the state that chapter's first
command assumes. Run the box, and the chapter behaves as written.

## 0. The problem, the promises, the words

### 0.1 The problem: where credentials leak

A credential on a personal machine leaks through a handful of well-worn holes,
and none of them is exotic:

- **A `.env` file inside a repository.** It is one `git add -A` away from a
  public push, and one `.gitignore` accident away from being committed at all.
  Even deleted, it lives in history — and in every clone of it.
- **The command line.** `deploy --api-key=sk-...` puts the value in the process
  table, where `ps` shows it to every other user and every backup agent on the
  machine. A process's arguments are not a secret.
- **The shell history file.** A password typed into an interactive command
  lands in `~/.zsh_history` in plain text, synced wherever dotfiles go.
- **Hardcoded values in a script.** The script is shared, screenshotted, and
  pasted into a chat window to ask for help — credential included.
- **An AI agent's context.** The credential pasted into a prompt travels into
  a transcript, possibly beyond it, and stays there indefinitely.

Every one of these has the same shape: a value that many surfaces can read, in
a place that was never designed to hold it. Keyspout's answer is not to hide a
file better. It is to change where the value lives so those surfaces no longer
see it: sealed in a vault that only the right key material can open, delivered
to a process only for the moment that process needs it, deleted on a schedule
a proof exists for, and never accepted as a command-line argument.

### 0.2 What Keyspout promises - and what it does not

**What it promises:**

- **Sealed at rest.** A secret is encrypted to the recipient's key before it
  touches the store. A process that cannot open the seal cannot read it; an
  attacker who copies the store copies ciphertext.
- **Scoped delivery.** An agent that receives a secret gets a time-limited copy
  named at the exact version it was granted — not the store, not the vault, not
  your other secrets.
- **Proven deletion schedules.** A lease exists only after the cleanup job has
  *run and been proven to run*. The host refuses to mint a lease against a
  sweeper that never swept.
- **An honest audit trail.** Every store, share and delete is recorded, and the
  log can verify itself. "Who did that?" is a command with an answer.
- **Honest posture.** `ksp status` tells you what this host can and cannot
  enforce before you rely on it — not the best case, the actual case.

**What it does not promise.** These limits are design decisions, stated in
[Rules this build will not bend](#rules-this-build-will-not-bend), and every
one costs something:

- **Deletion is best effort, never erasure.** No sweep or expiry recalls a
  copy someone already saved elsewhere — a saved key and ciphertext pair stays
  decryptable, and no cleanup here claims a deletion time.
- **A Mac confines no paths.** macOS has no Landlock, so a child process runs
  unconfined and the memory barrier is the weaker `mlock`. The status command
  says so on every run rather than pretending.
- **Rotation does not revoke the past.** An old artifact still opens with the
  old key; withdrawing a grant does not recall a copy already taken.
- **`consume` deletes, but nothing is exactly-once.** Concurrent reads and
  copies survive; only later fresh fetches are prevented.

### 0.3 Words you will meet

One sentence each, no jargon inside the definitions:

| Word | Meaning |
|---|---|
| **sealed** | Encrypted so that only the named recipient's key can open it. |
| **principal** | An identity in a deployment: one admin, one user, or one agent. |
| **vault** | Your sealed container, opened with a password only you type. |
| **recovery phrase** | Words that rebuild the vault if the account is lost. |
| **record** | One version of one secret, stored sealed. |
| **agent** | A tool or script you enrolled so it can receive named secrets. |
| **lease** | A time-limited copy of a secret handed to an agent. |
| **grant** | The admin's signed permission that names a secret and a recipient. |
| **token** | The file that carries a lease or a grant to a process. |
| **sweep** | The scheduled cleanup that removes expired versions. |
| **sweep proof** | Signed evidence that the sweep ran, which is what admits a lease at all. |
| **bound** | A vault tied to a UNIX account, so your commands read your store. |
| **binding** | The status line that says which account the deployment belongs to. |

## 1. Set up in one command with `ksp-op`

**Setup for this section.** A Mac or Linux machine with `ksp` and `ksp-op`
installed (see [Reference](#10-reference)), sudo, and about five minutes. If
the `keyspout` account does not exist yet, create it first — the tool reads
where that account's home is, and a host without the account has no answer:

```bash
sudo sysadminctl -addUser keyspout -password - -shell /bin/zsh   # macOS
sudo useradd --create-home keyspout                              # Linux
```

```bash
sudo ksp-op setup            # prints the delta, then asks; `--yes` applies without asking
sudo ksp-op setup apply      # prints the same delta, performs it, writes result-NNNN.json
ksp-op status                # binding: <you>
```

`ksp-op setup` runs twelve steps: the admin account's home at `0711`, the
layout, `ksp init` and `ksp admin init `as the `keyspout` account, the admin's
sealed vault, the handover that makes it **your** deployment
(`ksp admin user add` — the one that binds the vault to your account), the
widened `config.toml`, and `ksp agent enroll`. What each step runs as and why
is told once, in [QUICKSTART.md](QUICKSTART.md), which is written around this
command; this chapter is the reference it assumes.

**`binding:` is the proof.** The status line names the account the deployment
belongs to. `binding: bruj0 (uid 501)` means the handover ran and the vault is
bound to that account, which is what makes the two-account shape work. If it
reads `none`, no handover has run: the deployment belongs to whoever created it
and the account you meant to bind cannot read it. That is a provisioning fault,
not a supported shape. A deliberately single-account deployment runs the same
handover against your own account and prints the same `binding: <account>` line; see
[One account instead of two](#7-one-account-instead-of-two-what-actually-changes).

The tool asks for your vault password twice at a terminal, and once from a
script's stdin:

```bash
sudo ksp-op setup --yes < /path/to/passphrase   # 0600, never argv
```

Never on the command line — argv is visible in `ps`, and `--passphrase-file`
is refused. A run without root stops at the first step that needs it, with a
sentence that names what to do. `--dry-run` prints the plan and reads no
password.

Other `ksp-op` verbs:

| Command | What it does |
|---|---|
| `ksp-op status` | The deployment, filtered to the lines worth reading |
| `ksp-op home` | `KSP_HOME`, `KSP`, `USER_ID`, `AGENT` — six `KEY=value` lines for scripts |
| `ksp-op asadmin …` | Run `ksp` as the administrator, for the commands that need that account's keys |
| `ksp-op reset --yes` | Remove a deployment; `--purge-account` also deletes the account |

The home comes from `KSP_HOME` and has no default — a home guessed from
`$HOME` would put an admin store inside your own tree while naming `keyspout`
as its owner.



## 2. Bring your current credentials in - from a file

**Setup for this section.** The deployment from
[Set up with ksp-op](#1-set-up-in-one-command-with-ksp-op), and your `.env`
file at a known path. The import ledger lives in the deployment home, so on
a two-account host the import runs as the admin — `ksp-op asadmin ksp
import …` — exactly like every other command that writes the store's shared
records. On a single-account host it is just `ksp import …`.

Import is **ingest only**: it copies values **into** the sealed store and
never hands one out. Every import refusal exits `13`, because each one is a
well-formed invocation of something this binary will not do, and the message
names the accepted form. This is also why `ksp export` does not exist — the
shortest way to keep a value from leaking out is to have no command that
does it.

A `.env` file (or a JSON object of string values) imports in one command:

```bash
ksp-op asadmin ksp import --from-file .env --own
```

```
records:   1 written
  IMPORTED_KEY                     new  v1
```

Use `--format env` or `--format json` when the extension does not say. The
target is `--own` for the admin's own vault, or a principal UUID
(`--to-principal`) to seal into a user's subtree:

> **Known defect D20:** measured 2026-12-06 in the macOS guest, on a clean
> two-account deployment, `ksp import --from-file … --to-principal <UUID>`
> refuses with `the store could not be read to find the next version` —
> reproduced as the admin, from a PTY, and with the vault password on stdin —
> while `--own` succeeds in the same session. See
> [`docs/known-defects.md`](docs/known-defects.md).


## 3. Store, read and erase your secrets

**Setup for this section.** The deployment from
[Set up with ksp-op](#1-set-up-in-one-command-with-ksp-op), run as yourself
at your terminal, with `KSP_HOME` pointing at the deployment home — on the
guest that is where the store lives, and $HOME would find nothing:
`export KSP_HOME=/Users/keyspout/.ksp`. The manual's
[Before you start](#before-you-start) sets the same variable.

Values go in on **stdin, never argv** — argv is visible in `ps`:

```bash
printf 'my-secret-value' | ksp secret set s1 --name db_password
```

```
s1  level=user  version=1
```

Running it again writes **version 2** and leaves version 1 in place. Versions
are never overwritten.

```bash
ksp secret ls         # the records, no password needed: metadata, not values
ksp secret get s1 --reveal     # the value, printed only to a terminal you control
ksp secret rm s1              # one version, password on stdin
```

`ksp secret ls` needs no password: it reads record metadata, not a value.
`secret get` and `secret rm` do, because both open the vault — a terminal
prompts, and a script names a file with `--passphrase-file`.

Erase what a schedule already expired, in bounded batches:

```bash
ksp secret purge-expired --limit 100   # one batch, at most 100
ksp secret gc                           # repeat until nothing is left
```

Two commands still need a file rather than a terminal prompt — the sweeper
arming and the scheduled job's passphrase — collected in
[The two commands that still need a file](#the-two-commands-that-still-need-a-file).

`ksp vault rekey --threshold 2 --shares 3` re-shares the sealed vault: a new
recovery phrase, the same password, and the old phrase retired. The password
does not change; what changes is the sharing of the sealed bundle.

Read-only neighbours: `ksp status`, `ksp policy list` and `ksp policy show`,
`ksp principal list`, `ksp backend list`, `ksp vault status`, `ksp audit` —
all run as you, all documented in [Reference](#10-reference) and the
[original walkthrough](#the-original-walkthrough).

There is no `ksp export`. The binary refuses to hand a value out through one,
because ingest-only is the design: values enter through `secret set` or
`import`, and leave only through a delivery to a child process.

## 4. Give an agent a secret, and let it use it

**Setup for this section.** The deployment above, plus one enrolled agent
(chapter 5 creates one) and a sweeper that has run and proven itself at least
once — on `file`, no lease is admitted until a sweep proof exists.

A **grant** is signed permission naming a secret and a recipient; the **share**
makes the copy; `ksp run` hands the value to a child through its environment:

```bash
ksp-op asadmin admin policy --agent "$AGENT" --secret s1   # the grant, by the admin
ksp secret share s1 --agent "$AGENT" --name db_password \
  --out "$KSP_HOME/token.ksp" --ttl 7200                    # the leased copy
ksp run --token "$KSP_HOME/token.ksp" --env DB_PASSWORD -- /usr/bin/printenv DB_PASSWORD
```

The share asks for your vault password at the terminal — the value is sealed to
the agent's key with a fresh content key, and `--ttl` is bounded by the sweep
cadence the host has proven. `secret share` with `--policy <POLICY>` delivers
through a signed grant instead of minting a copy; the publication entry was
sealed to the agent when the admin created the policy, so it takes no password.

Inspect and recall what you shared:

```bash
ksp token list
ksp token inspect --token "$KSP_HOME/token.ksp"   # scope, expiry, key ids; never a key or a value
ksp token revoke <jti>
```

`ksp token mint` performs the same copy `secret share` asks for — one
implementation, two names. `ksp token lease` is refused **by design**, and the
refusal is worth quoting: opening an existing agent-level record needs the
content key its envelope sealed to that agent, and unwrapping it in your
command would be the key escrow the levels exist to prevent. A lease is
produced from the source by `token mint` or `secret share`, which take your
password; `token lease` cannot.

`ksp run --env-all` delivers every secret the delivery names; `--consume`
deletes the exact version after the child runs, and reports. Consume is not
exactly-once: concurrent reads and copies survive.

## 5. Manage your agents

**Setup for this section.** The deployment from chapter 3, run as yourself —
**creating agents is a user-side action.** `agent enroll` writes keys under
your account; the admin signs grants, never enrollments.

```bash
ksp agent enroll --agent "$USER-laptop"
ksp agent list                            # each agent's UUID and display name
ksp agent pubkey --agent "$USER-laptop"   # the two public keys, for a fingerprint check
ksp agent rotate --agent "$USER-laptop" \
  --signing-key-id "$USER-ed25519-2" --recipient-key-id "$USER-x25519-2"
```

`pubkey` and `rotate` take either form `agent list` prints: the UUID or the
display name. The UUID wins when both match, because it is the identity and a
name is metadata.

`rotate` needs both key IDs named. They are not derived from a counter and not
reused: deriving them would collide on a second rotation, and reusing the old
ones would leave two different keys answering to one name. Give each rotation a
new pair, as above. Nothing already sealed to the old keys breaks — the old
bundle is retained beside the new one.

Verify the fingerprint when it matters — it binds the agent's identity to both
public keys and their key IDs.

Rotation changes **future** minting and new trust state. It does not revoke the
old offline pairs: an artifact sealed to the old keys still opens with them,
and withdrawing the upstream credential is a separate action.

There is no `agent revoke`. To pull an agent's access back, revoke the *grant*
(`admin revoke`, by the admin) or the outstanding tokens (`token revoke`, by
you) — see [Administrate](#9-administrate).

## 6. Bring credentials in - from an external manager

**Setup for this section.** The deployment from chapter 2, plus a
declaration file in `<KSP_HOME>/integrations/` describing your manager, and
the manager's session credential **in your environment, as a named
variable** — never a value in the declaration.

An adapter declaration is small TOML, quoting `ksp import --schema`'s
example:

```toml
name = "bitwarden"
kind = "cli"
binary = "bw"
credential_env = "BW_SESSION"

[ops.list]
argv = ["list", "items", "--search", "{selector}"]

[ops.read]
argv = ["get", "item", "{key}"]
extract = "login.password"
```

`kind` is `cli` (runs a binary) or `http` (calls an endpoint). The
credential is named, never written: `credential_env` holds the **name** of
the environment variable, and import reads it from your environment without
prompting. `ops.list` must enumerate what the selector matches, and each
listed item carries an `id` or `key` — that name is what an import is joined
to the store by, because a list position is not stable.

Import through the adapter:

```bash
ksp-op asadmin ksp import --from bitwarden --selector "my-project" --own
```

`--selector` is required with `--from`: an adapter without a selector would
read whatever it defaults to, and a selector broader than intended is how
one team's secrets reach another team's vault. Refuse a selector that is too
broad on purpose once, and read the exit-`13` message — it names the
accepted form.

Two self-documenting flags: `ksp import --list-adapters` prints the adapters
this host declares and what each can do; `ksp import --schema` prints the
whole declaration contract.

## 7. One account instead of two, what actually changes

A Keyspout deployment does not have to use two accounts. On one account, the
same person runs every command and there is no handover — the deployment's
vault is still bound to an account, because `admin user add` records one either
way.

**Setup for this section.** One account, no `keyspout` admin account:

```bash
ksp init
ksp admin init --vault vault-1 --user "$USER" --key-id "$USER"
printf 'vault password' | ksp admin user add --unix-user "$USER"
```

`binding: <your account> (uid <n>)` in `ksp status` is the marker of this shape —
measured 2026-12-06 on both macOS and the guest, a clean single-account
deployment prints `binding: bruj0 (uid 501)`, never `binding: none`. `none`
appears only when no handover has run, which on a single account means
`admin user add` was skipped or failed.

- **The admin and the user are the same person.** The admin signing key, the
  vault and the agent keys all live under your one home. You still enrol agents
  and sign grants; you do both halves as one account.
- **No UNIX-account boundary.** The separation between the admin's files and
  yours was filesystem permissions between two accounts. With one account, that
  boundary does not exist — any process running as you can read both halves.
  On Linux, Landlock is what would separate your agent's reading from your
  own, and that is a process tree, not an account; on a Mac there is no
  Landlock either way. See [0.2 What Keyspout promises](#02-what-keyspout-promises-and-what-it-does-not).
- **What does NOT change:** every command is the same. `secret set`, `secret
  share`, `ksp run`, import, rekey, rotate — all of it runs exactly as
  documented in the chapters above, with the same outputs and the same
  refusals. You only drop the `asadmin` dance, because there is no second
  account to become.

What actually differs, action by action:

| Action | Two accounts | One account |
|---|---|---|
| `admin` commands | run through `ksp-op asadmin` or `sudo -u keyspout` | run directly; you hold both roles |
| your vault password and the admin's | two different secrets, by design | one password, one vault |
| `admin put --own` | seals to the admin's own vault, the publication source | same command; the distinction is bookkeeping, not access |
| token reach | the agent reads only its level; your `user` level is another account's `0700` | the agent reads its level; your other files are reachable by any process running as you |
| sweep scope | the deployment's sweep is armed by the admin, proven per schedule | identical; the sweep does not care how many accounts there are |
| audit view | each principal sees its own actions | you see both halves of every action, because you performed both |
| what a compromised process can reach | the account it runs as, plus the group-readable publication token | everything: both halves live under one home |

The last row is the whole cost of the single-account shape, and the reason the
two-account deployment exists. Nothing else about day-to-day use differs: the
commands, their outputs and their refusals are the same, so every chapter above
reads the same either way.

## 8. Set up by hand, without `ksp-op`

**Setup for this section.** The same machine as
[Set up with ksp-op](#1-set-up-in-one-command-with-ksp-op), when `ksp-op` is
not available or you want to see every command the tool wraps.

The manual route is the long form of the section above, and exists because a
refusal only makes sense if you know what the wrapped command was doing. Every
step names the account it runs as and the output to expect:

| Step | The walkthrough section |
|---|---|
| Create the two accounts | [1. Create the two accounts](#1-create-the-two-accounts) |
| Configure the host | [2. Configure the host](#2-configure-the-host) |
| Initialise the deployment | [3. Initialise the deployment](#3-initialise-the-deployment) |
| Enrol the user | [4. Enrol the user](#4-enrol-the-user) |
| Set up the sweeper | [5. Set up the sweeper](#5-set-up-the-sweeper) |
| Enrol the agent and store a secret | [6. Enrol the agent and store a secret](#6-enrol-the-agent-and-store-a-secret) |
| Share it and run it | [7. Share it and run it](#7-share-it-and-run-it) |

The exact commands and their expected outputs are in the
[original walkthrough](#the-original-walkthrough) below, one step per section
with the account it runs as. The Linux differences are collected in
[Where Linux differs](#where-linux-differs).

## 9. Administrate

**Setup for this section.** A two-account deployment from
[Set up with ksp-op](#1-set-up-in-one-command-with-ksp-op), `ksp-op home`'s
`USER_ID` and `AGENT` in your shell, and an `asadmin` helper for the admin
account:

```bash
export KSP_HOME=/Users/keyspout/.ksp
KSP="$(command -v ksp)"
asadmin() { sudo -u keyspout -H env KSP_HOME="$KSP_HOME" LC_ALL=C "$KSP" "$@"; }
```

The admin arc, in the order it has to happen:

```mermaid
sequenceDiagram
    autonumber
    participant Admin as admin, as keyspout
    participant K as ksp
    participant Pub as granted level
    participant You
    Admin->>K: admin seal-vault
    K->>Pub: the vault every entry's content key is sealed to
    Admin->>K: admin put published --own
    K->>Pub: the admin's own record, the plaintext source
    Admin->>K: admin policy create --user and --agent
    K->>Pub: publication entry, sealed to that agent
    K-->>Admin: policy id, and the delivery token
    You->>K: secret share published --policy ID
    K-->>You: the token, keyless
```

**Signing is the admin's job; enrolling is yours.** The admin signs the
policy that names the user, the secret and the agent; the user runs
`agent enroll` on their own account, because the agent keys must live under
the user's home. `ksp-op setup` runs both halves in the right order — its
step 6 signs, its step 11 enrols as you.

### 9.1 First init

What `admin init` does — the signing key, the anchor, the two UUIDs and which
one to capture — is told in
[3. Initialise the deployment](#3-initialise-the-deployment) in the
[original walkthrough](#the-original-walkthrough). On a `ksp-op` host this
step already ran; read it to understand what refusals mean.

### 9.2 The admin's own secrets

The admin's vault is what every publication entry's content key is sealed to,
one per deployment:

```bash
asadmin admin seal-vault
```

```
admin seal-vault: principal=736e3c4f-7543-4f62-9438-051cc313ba47
```

Then the record a publication is made from, sealed at the **admin's own
principal**. `--own` needs no password at all: the value arrives on stdin and
the record is sealed to the admin's public recipient key. A record sealed to
the *user* cannot be opened by the admin, so a policy whose only source was
that record would have no plaintext to publish.

```bash
printf 'value-the-admin-publishes' | \
  sudo -u keyspout -H env KSP_HOME="$KSP_HOME" "$KSP" admin put published --name published --own
```

```
admin/published  level=admin  version=1
```

### 9.3 Enrolling users

`admin user add` enrols a user: her vault, her keys, the policy naming them,
the binding handover. What `binding:` proves and what a failed handover means
is in [4. Enrol the user](#4-enrol-the-user) in the
[original walkthrough](#the-original-walkthrough), and
[One account instead of two](#7-one-account-instead-of-two-what-actually-changes)
shows the shape it takes when the user and the admin are the same account.

### 9.4 Enrolling agents

The choreography above is the whole picture: the admin signs (9.2, 9.5), the
user enrols (`ksp agent enroll`, chapter 5). There is no admin command that
enrols an agent into a user's keys — that direction does not exist, and any
workflow that needs it must run the user's command as the user.

### 9.5 Sharing secrets with users and agents

One grant is one (user, secret, version, agent) edge, signed by the admin and
sealed to the agent:

```bash
asadmin admin policy create --user "$USER_ID" --secret published --version 1 \
  --agent "$AGENT" --json
```

The JSON report carries the policy id and the delivery token; the user
exports it with `secret share --policy <POLICY>` — no password, because the
token carries a publication reference and no content key. With `--any`
instead of `--agent`, the grant is **cooperative**: no publication entry, no
token, and the user delivers the value herself; the grant records that she
may.

Policy writes are reversible and on the record: `admin policy update`
re-signs one grant at the next revision; `admin policy delete` withdraws one
and removes its artifact; `admin revoke` withdraws one grant and records the
decision. A bare `admin policy --agent … --secret …` write **merges** — the
grants it does not name are kept — and `--replace` writes the named grants as
the whole set, withdrawing every other. That is the only way to drop several
at once, and its report lists what it withdrew.

Read-back: `admin policy list` and `admin policy show` (admin-scoped, every
policy) versus the user-side `policy list` and `policy show` (only the ones
naming you).

### 9.6 The sweeper, and admin hygiene

A lease is a promise about when a copy stops being fetchable, so this build
refuses a lease until something has **proven** a cleanup runs. Turning that
gate on is the step people skip — the full arming commands, the printed unit
or property list, and the one-run proof are in
[5. Set up the sweeper](#5-set-up-the-sweeper) in the
[original walkthrough](#the-original-walkthrough):

```bash
asadmin backend arm-sweep --interval 1h \
  --scope "p/vault-1/$USER_ID/agent-*" \
  --credential ksp-sweep --grant "delete:p/vault-1/$USER_ID/agent-*" \
  --identifier ksp-sweep.service --kind systemd
asadmin secret gc          # the run that writes the proof
```

After a proven cadence, a lease is admitted at twice the proven interval.

Audit and listing: `admin audit` reads the acknowledgement journal and the
signed reports beside it; `admin list` lists every record path across
levels; `ksp-op status` is the filtered report the operator reads. Reading
the log itself is [Reading the audit log](#reading-the-audit-log), and a
drifted root report is [If status reports a drifted root](#if-status-reports-a-drifted-root).

## 10. Reference

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Unexpected internal failure |
| `2` | Policy denied the operation |
| `6` | Key material is missing or unreadable — also a wrong password |
| `7` | The backend's capability or admission floor refused the lease |
| `8` | The proof of possession was invalid or missing |
| `9` | The delete failed; the record may still be present, a retry may help |
| `10` | The child ran after the record was removed; it is gone, retrying cannot help |
| `11` | A compliant run was refused because the backend requires consumption |
| `12` | The audit log did not verify |
| `13` | The invocation was malformed; the message names the accepted form |

`9` and `10` are separate on purpose: one says *try again*, the other says *ask
for a new delivery*. `13` is separate from `1` and `2` for the same reason: a
typo, a crash and a policy decision need three different responses from a caller,
and one integer cannot say all three.

---

## Where your state lives

```
$KSP_HOME/
├── vault.cbor            the user's sealed vault — needs the password (0600)
├── admin-vault.cbor      the admin's vault: what a publication entry's
│                         content key is sealed to (0600)
├── policy.cbor           the admin-signed grant set, for the leased path
├── admin-anchor.cbor     the admin public key this host pins      (0644)
├── deployment.cbor       the vault and principal identifiers, and public keys (0644)
├── config.toml           this host's capability configuration (0644, two accounts)
├── admin/                the admin signing key          (0700, owner-only)
├── agent/                enrolled agent key bundles     (0700, owner-only)
├── enrolments/           signed enrolment records, one per agent (0755)
├── store/
│   └── p/<vault>/<principal>/
│       ├── principals.cbor      the registry: who is in this deployment (0644)
│       ├── policy-events.jsonl  the admin's grant decisions             (0640)
│       ├── user/                the principal's own records            (0700)
│       ├── agent-<id>/          a leased copy, sealed to that agent    (0700)
│       ├── granted/             the publication a grant delivers from  (0750)
│       └── policies/            the token a grant minted               (0755)
├── store/intents/        arm records, and each copy's use counter (1770, sticky)
├── sweeper/proofs/       sweep proofs, readable by any principal (0755)
├── sweeper/armings/      armed schedules, one per backend+scope   (0755)
├── journal/              deletion acknowledgements            (0700)
├── audit/                one writer segment per principal      (0711)
├── layout.cbor           which uid owns which root, recorded at creation
├── issuance.jsonl        what this host minted (written on the first lease)
└── pw                    the admin's copy of the password — Keyspout never
                          writes this; you do, for the two commands that unseal
                          the admin vault
```

Every row above has one mode in one table, and `ksp status` measures the disk
against it. Inside `store/`, each principal's root is `0711` and the level
directories under it are `0700`: a principal that can *name* a level traverses
into it, and one that cannot name it cannot list the siblings it might guess.

`granted/` is `0750` and `policies/` is `0755`, both in the store's **group**.
That is the group from step 1, and it is why the two accounts have to share one:
the user exports the token the admin wrote, and a group neither account is in
leaves her reading "no delivery token was issued" about a file that exists.

Back up `vault.cbor`, `admin-anchor.cbor`, `admin/` and `agent/`: they are the
identities, and replacing them changes who can read what. Losing the password
loses the vault; the recovery phrase restores the sealed file, not the password.

---

## Reading the audit log

`ksp audit` prints the log's projection, scoped to whoever proves a pinned key:
the tenant by opening its vault, the admin by loading the key its anchor pins.

```bash
ksp audit --admin
```
```
audit: scope=complete  segments=3  records=4  unknown=0  malformed=0  unreadable=0  withheld=0
note: this view has not checked signatures or chain links; `ksp audit verify` checks them
note: records are grouped by chain (writer); the order between chains is each writer's timestamp claim, not a sequence this host can prove
record: actor=…  signer=admin-2026  component=sweeper  operation=sweep  outcome=success  code=0  at=1794097663  segment=audit/…/segment-admin-2026.cbor  index=0
record: actor=…  signer=admin-2026  component=sweeper  operation=sweep  outcome=success  code=0  at=1794097672  segment=audit/…/segment-admin-2026.cbor  index=1
record: actor=…  signer=<you>-ed25519-1  component=cli  operation=put  target=vault-1/user/s1/1  outcome=success  code=0  at=1794097656  segment=audit/…/segment-<you>-ed25519-1.cbor  index=0
record: actor=…  signer=…-ed25519-1  component=agent  operation=deliver  target=vault-1/agent-…/s1/1  outcome=success  code=0  at=1794097668  segment=audit/…/segment-…-ed25519-1.cbor  index=0
```

The second note is the one that explains the ordering: records are grouped by
chain, and the order *between* chains is each writer's own timestamp claim. The
admin's two sweep records therefore appear before the user's `put` even though the
`put` happened first — that is not a bug in the view, it is the view declining to
claim a global sequence it cannot prove.

Read the header as a list of what was *counted*, not as a verdict:

- `records` counts what this build could decode and attribute. `unknown` counts
  records whose kind this build does not know — they are printed with their field
  names and the *shape* of each value, never its text or bytes, because a writer
  this build does not know has not agreed to the no-secret rule. `malformed`
  counts records that would not decode; they are printed as findings, and the
  walk continues past them.
- `withheld` counts unknown records a narrowed view (`--principal`) can see but
  not attribute. Counting without printing is deliberate: the count says the log
  is not fully rendered, the refusal says whose record it is not.
- Nothing here says the log is complete or valid. It has not checked a signature,
  a chain link or a head, and it says so. `ksp audit verify` is the command that
  checks them — and it too reports `completeness unknown` unless a head digest
  arrives from outside the log.
- `--json` emits one object per record in record order, with a `kind` tag, from
  the *same* decoded value the human view renders. A record this build cannot
  classify is emitted as `unknown-record` with its raw fields; one that will not
  decode is emitted as `malformed` with a reason. Neither is dropped.

### The shape of the JSON output, and how to bound the read

**`--json` on the scoped view is JSONL, not one object.** It is the only command
that behaves this way, and the reason is that a log grows without limit: one
object per record lets a consumer read a record at a time instead of buffering the
whole log. The first line is a header, and every later line is a record:

```
$ ksp --json audit
{"kind":"log","records":2,"total":2,"segments":2,...}
{"kind":"audit-record","actor":"…","component":"agent","operation":"deliver",...}
{"kind":"audit-record","actor":"…","component":"cli","operation":"put",...}
```

A consumer reads the whole output as one JSON document and fails with
`Extra data: line 2 column 1`. Split on newlines and branch on `kind`.

**The tenant view needs the vault password.** Supply it with
a terminal prompt, or pipe it on stdin. A caller that leaves stdin open and
never writes to it is refused with exit `6` rather than left waiting: an open pipe
never delivers, and a hang produces no exit code and no message.

`audit verify` and `admin audit` read no vault and need no password. `audit
--admin` reads the **admin signing key**, so it runs as the admin account and
needs no password there — run as the user it is refused with exit `6`, because the
key is `0700` and belongs to the admin. In a two-account deployment the cheapest
read is `asadmin audit --admin`.

**The read is bounded by default.** `--limit` caps the record lines emitted, and
`--limit 0` reads without a bound. The header reports `records` (what this
invocation emitted) beside `total` (what the scope holds), so a truncated view is
never mistaken for a complete one:

```
$ ksp --json audit --limit 1
{"kind":"log","records":1,"total":3,"limit":1,...}
```

**`--since` filters by each record's own timestamp**, as `<n><s|m|h|d>`:

```bash
ksp audit --since 1h --limit 50
```

A duration that will not parse is a usage error (exit `13`) naming the accepted
forms, rather than a window nobody asked for.

---

## If `status` reports a drifted root

```bash
ksp status
# permissions: 2 of 16 protected roots drifted
#   drift:     /Users/keyspout/.ksp is mode 0755 owned by uid 502; expected directory mode 0711 owned by unrecorded
#   drift:     /Users/keyspout/.ksp/admin is mode 0775 owned by uid 502; expected directory mode 0700 owned by uid 502
```

The first of those two is the one step 1's `chmod 0711` prevents: `mkdir -p`
creates the home `0755`, and the layout expects `0711`. The second is a widened
key root.

Until those lines are gone, `ksp run` and `ksp admin put` refuse with exit `7`:

```
ksp: a protected root has drifted, so no record will be read or written: /Users/keyspout/.ksp/admin is mode 0775 owned by uid 502; expected directory mode 0700 owned by uid 502
ksp: refused (exit 7: the backend or the host layout cannot admit this lease)
```

The boundary is the mode, so a widened key root is not a root Keyspout will read
through. Keyspout does **not** repair it for you — silently tightening a
directory would erase the drift, and the operator is the one who has to know.
Fix it by hand, then re-measure:

```bash
chmod 0711 "$KSP_HOME"           # the home, if it is the one that drifted
chmod 0700 "$KSP_HOME/admin"     # the mode the message names
ksp status                        # permissions: … match the layout
```

A mode *narrower* than the table (say `0700` where it says `0755`) is reported
as `narrowed` and does not refuse: it grants less, so it is a problem for
whoever must write there, never a weaker boundary.

---

## Rules this build will not bend

- **No secret in argv.** Values go in on stdin; passwords are typed at a prompt or
  piped from a secret manager. The two commands that cannot prompt are named in
  [The two commands that still need a file](#the-two-commands-that-still-need-a-file).
- **`--reveal` writes to stdout**, which a shell redirects, a terminal scrolls
  back and a paste buffer keeps. `ksp run --token …` is the surface that hands a
  value to a child through its environment, never its argv. On `file` a token is
  minted only once a sweep proof exists, so an unproven host refuses at the mint
  step, not at the hand-off.
- **A refusal is not a bug.** When something exits `7`, read `ksp status`: the
  host told you in advance what it cannot hold.
- **Rotation and revocation change the future, not the past.** An old artifact
  still opens with the archived key, and a withdrawn grant does not recall a copy
  already taken — nor a value the agent read through step 8's publication.
- **A policy write merges; `--replace` is the destructive one.** `admin policy
  --agent … --secret …` adds the grants you name and keeps the ones you did not.
  `--replace` writes the named grants as the whole set and withdraws every other,
  and its report lists what it withdrew. Neither is a no-op you can undo: an
  un-named grant that `--replace` withdrew is gone.
- **Deletion is best effort.** No sweep, expiry or revoke here can recall a copy
  someone already saved — a saved key and ciphertext pair stays decryptable.

---

## Where you are now

```mermaid
flowchart TD
    Done["Working deployment"] --> A["admin account owns the signing key"]
    Done --> B["user account owns the vault and records"]
    Done --> C["sweeper proven, leases admissible"]
    Done --> D["agent enrolled, secret delivered and consumed"]
    Done --> E["audit chain unbroken"]
    Done --> F["no path confinement, macOS"]
    F --> G["run the gate in a Linux VM for that"]
```

## Where Linux differs

The commands are the same on Linux. Six things differ, and each is a property of
the host rather than of the workflow — the first two change what you type, and the
rest change only what you read back.

### 1. The scheduler the default names

`arm-sweep` with no `--kind` picks the platform's own scheduler:

| Host | Default `--kind` | Artifact it prints |
|---|---|---|
| macOS | `launchd` | a property list |
| Linux | `systemd` | a unit plus timer |

`--kind systemd` is accepted on a Mac and `--kind launchd` on Linux, because an
operator may be writing an artifact for the other machine. Step 5 passes
`--kind systemd` explicitly, which is why its output reads the same on both.

**Linux note:** drop the flag and you get a systemd unit. Install it with
`systemctl link` and `systemctl enable --now`, as the printed template says.

### 2. The requirement level `ksp init` writes

`ksp init` probes the host and records what it can establish. The level follows
the measurement, so the two platforms write different files:

| Capability | Linux | macOS |
|---|---|---|
| Path confinement | `requirement = "required"` — Landlock is available | `requirement = "optional"` — no Landlock, so a run continues |
| Memory barrier | `requirement = "required"` — `memfd_secret` | `requirement = "required"` — `mlock`, reported `weakened` |

**Linux note:** your `config.toml` will say `required` for confinement, and
`ksp status` will report `confinement enforced (landlock available …)` instead
of the `none` in step 2. That is the stronger guarantee, not a difference in the
commands.

### 3. What each platform cannot prove

| What | macOS | Linux |
|---|---|---|
| **Path confinement** | `none` — no Landlock; the child runs unconfined | `landlock` enforces a real ruleset |
| **Memory barrier** | `weakened` — `mlock` only | `memfd_secret` / `sealed_memfd` |
| **Two-account binding** | works — `dscacheutil` + `dseditgroup` | works — `getent` + `usermod` |

Both are *capability* limits that every run discloses, not gaps in the workflow.
The two-account binding in step 4 works on both platforms; it resolves the
store's group with the host's own tool.

To see the enforced confinement, run the gate's Linux half:

```bash
colima start
colima ssh -- bash -lc '
  export PATH="$HOME/.cargo/bin:$PATH"
  sudo -n rm -rf /tmp/ksp-gate-root-target
  cd "$PWD" &&
  CARGO_TARGET_DIR=/tmp/ksp-gate bash scripts/ksp-gate.sh vm < /dev/null'
```

```
== vm part passed
```

### 4. The shell

macOS defaults to `zsh`; most Linux distributions default to `bash`. Every block
on this page parses and runs under both. The one place it matters is the `PATH`
line in [Install](#install), which belongs in `~/.zshrc` on a Mac and
`~/.bashrc` on Linux.

### 5. Creating the `keyspout` account

`asadmin` uses `sudo -u keyspout -H env …`, which works on both. The account has
to exist first, and the tool that creates it differs:

```bash
# macOS — -GID 20 is `staff`, the group every ordinary macOS account is in
sudo sysadminctl -addUser keyspout -UID 502 -GID 20 -shell /bin/zsh -home /Users/keyspout

# Linux — -g puts the admin in *your* group, which is the group the store uses
sudo useradd -M -N -s /bin/sh -g "$(id -gn)" \
  -K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0 keyspout
```

Step 1 covers the macOS form in full. On Linux, `-K SUB_UID_COUNT=0 -K
SUB_GID_COUNT=0` avoids drawing from a shared subordinate-ID pool, which fails on
hosts that have none spare; it has nothing to do with what the deployment needs.

**Linux note:** use `useradd`, not `dscl`. And on either platform, check the
account is resolvable before the next step: `id keyspout` must print a uid.

### 6. The group the two accounts share

This is the difference that fails quietly, so it gets its own entry.

The store holds its shared material at `0640` and `0750` in **one group**: the
publication a grant delivers from, the token the grant mints, `policy-events.jsonl`
and the registry. Both accounts have to be in it.

On macOS they already are: `-GID 20` puts the admin in `staff`, and so is every
ordinary account. On Linux the two have no group in common unless you say so, and
`-g "$(id -gn)"` in step 1 is the way to say it.

Leaving it out does not fail at creation. It fails later, in two places that do not
name the group:

```
$ ksp secret share published --policy a0e6819f…
ksp: no delivery token was issued for policy a0e6819f…; expected it at …/policies/a0e6819f….token
ksp: refused (exit 2: policy denied the operation)
```

The file is there. The user cannot read it, and the message reports the absence it
observed. `sudo ls -l` on the `policies/` directory shows a `0640` file in a group
she is not in, which is the whole diagnosis.

Check it before you need it:

```bash
id -gn keyspout           # the admin's group
id -Gn                    # yours, as a list
```

---

## Install

Only needed if `ksp version` failed at the top. Both platforms install the same
two binaries from the same place; pick the channel that matches the way you
manage software on the machine.

**`ksp` is the CLI.** **`ksp-op` is the deployment orchestrator** the
[quickstart](QUICKSTART.md) drives. Confirm both arrived after any install:

```bash
ksp version && ksp-op help | head -3
```

```
ksp 1.3.0
ksp-op — deployment orchestration for a two-account Keyspout host
```

If either command is not found, the shell has not picked up the install
directory yet. Open a new shell, or run `hash -r`, before concluding the install
failed.

### macOS

**Homebrew, which is the one you want if you already use it:**

```bash
brew trust bruj0/tap && brew install bruj0/tap/ksp
```

Homebrew 7 refuses a formula from a third-party tap until you trust the tap, and
the install fails with `Refusing to load formula ... from untrusted tap` if the
first half is skipped. After that, `brew upgrade` is how you get the next
version.

**The shell installer, if you do not use Homebrew:**

```bash
curl --proto '=https' --tlsv1.2 -LsSf \
  https://github.com/bruj0/keyspout/releases/latest/download/ksp-installer.sh | sh
```

It detects `aarch64` or `x86_64` and writes both binaries to `$CARGO_HOME/bin`
(`~/.cargo/bin` by default), so you never choose an architecture yourself. It
offers to add that directory to your shell profile; open a new terminal
afterwards.

**A browser download is quarantined.** Homebrew and `curl` installs are
unaffected; a tarball or `.dmg` saved by Safari carries the quarantine
attribute, and Gatekeeper refuses an unsigned binary that has it. Clear it once:

```bash
xattr -d com.apple.quarantine ./ksp ./ksp-op
```

### Linux

**The shell installer, which works on any distribution:**

```bash
curl --proto '=https' --tlsv1.2 -LsSf \
  https://github.com/bruj0/keyspout/releases/latest/download/ksp-installer.sh | sh
```

It writes both binaries to `$CARGO_HOME/bin` (`~/.cargo/bin` by default) and
offers to add that directory to your shell profile. It chooses the `gnu` build
only when the host reports glibc 2.35 or newer (Ubuntu 22.04, Debian 12, Fedora
36 and later) and falls back to the static `musl` build otherwise. If
`$CARGO_HOME/bin` is not on `PATH`, add it to your profile and open a new shell.

**A tarball, if you would rather place the files yourself:**

```bash
curl -LO https://github.com/bruj0/keyspout/releases/latest/download/ksp-x86_64-unknown-linux-musl.tar.xz
tar xf ksp-x86_64-unknown-linux-musl.tar.xz
sudo install -m 0755 ksp-x86_64-unknown-linux-musl/ksp \
  ksp-x86_64-unknown-linux-musl/ksp-op /usr/local/bin/
```

Swap the name for `aarch64-unknown-linux-musl` on ARM, or for the `gnu` tarball
on a host with glibc 2.35 or newer where you would rather link the system libc.
The `musl` build is static and starts on RHEL 8 and 9, whose glibc is older than
that; a `gnu` binary there installs and then fails with `GLIBC_x.y not found`.

**There is no `.deb` or `.rpm` yet.** `packages.yml` builds them, but it has not
run against a release, so no release page carries one and the download links a
reader might expect return 404. The shell installer and the tarballs above are
the Linux channels that exist today.

Browse the [release page](https://github.com/bruj0/keyspout/releases/latest) for
the `aarch64` files or a later version.

### Verify the install

```bash
ksp version
ksp-op help | head -3
```

That answers "is it installed, and which version". It does not answer "did this
file come out of that release's build", which is a separate and optional check:

```bash
curl -LO https://github.com/bruj0/keyspout/releases/latest/download/ksp-aarch64-apple-darwin.tar.xz
gh attestation verify ksp-aarch64-apple-darwin.tar.xz --repo bruj0/keyspout
```

**Point it at the archive, not at the installed binary.** `release.yml` attests
`target/distrib/*`, which is the tarballs and their checksum files. A verify
against `$(command -v ksp)` asks GitHub for an attestation whose subject is that
binary's digest, finds none, and fails with `HTTP 404`. Swap in the tarball name
for your platform.

Without `gh`, the same `sha256.sum` the release ships answers it. Download it
beside the archive and check:

```bash
curl -LO https://github.com/bruj0/keyspout/releases/latest/download/ksp-aarch64-apple-darwin.tar.xz
curl -LO https://github.com/bruj0/keyspout/releases/latest/download/sha256.sum
grep 'apple-darwin' sha256.sum | shasum -a 256 -c -
```

`sha256.sum` lists every asset, so the `grep` narrows it to the one you
downloaded and skips the rest, which would otherwise report `FAILED open or
read`. `shasum` prints `OK` or `FAILED` for the line that is left.

### Any platform, with Rust

```bash
cargo install --git https://github.com/bruj0/keyspout ksp
```

`cargo install` builds every binary in the crate, so this gives you `ksp` and
`ksp-op` in `~/.cargo/bin` from whatever `main` currently holds. To build one of
them on its own, in a checkout:

```bash
cargo build -p ksp --release --bin ksp-op     # target/release/ksp-op
```

**The shell script is not where fixes land.** The
[`scripts/ksp-op.sh`](scripts/ksp-op.sh) script still runs the same steps and
takes the same verbs, but D8, D9 and D10 were all fixed in the Rust binary, and
the script shares none of that code. Use it only to run the walkthrough from a
checkout that has not built the binary yet.

Two things about the binary are worth knowing, because both are measured and both
used to be wrong:

- **The passphrase reaches it on stdin, never argv.** There is no
  `--passphrase-file`: `sudo ksp-op setup --yes < passphrase.txt`, with the file at
  `0600`. At a terminal it prompts twice, because there are two sealed steps and a
  mistyped confirmation should be caught at the step that needs it; from a pipe it
  reads once and reuses the value for both.
- **A second `setup` skips what the first one did.** Steps that create or seal
  report `skipped (already done)` and the command exits 0. Until 2026-11-27 two of
  those predicates named paths nothing writes and the second run refused; see
  [`docs/known-defects.md`](docs/known-defects.md) D10.

### Agent skills

Seven skills teach an agent to drive `ksp` — set it up, report status, store and
share secrets, enrol agents, switch backends, recover, and read the audit log.

```bash
npx skills add bruj0/keyspout
```

`npx skills` needs Node 22.20 or later. It installs for every agent it detects and
keeps one canonical copy under `~/.agents/skills/`. **Verify the install** rather
than trusting the exit code — the CLI symlinks into `~/.claude/skills/` for Claude
Code and there are open issues where that symlink is never created:

```bash
npx skills list -g
ls ~/.agents/skills/keyspout-quickstart/SKILL.md
```

If the canonical copy is there and Claude Code still cannot see the skill, install
through its own plugin system instead:

```
/plugin marketplace add bruj0/keyspout
```

See [`skills/README.md`](skills/README.md) for the manual `cp -r` fallback.

### Build from source

Only if you want to modify the code. The workspace builds natively on both
platforms; the Linux-only adapters are target-gated, so a Mac build simply lacks
them.

```bash
git clone https://github.com/bruj0/keyspout.git && cd keyspout
cargo build -p ksp --release

mkdir -p ~/.local/bin
ln -sf "$(pwd)/target/release/ksp" ~/.local/bin/ksp
ln -sf "$(pwd)/target/release/ksp-op" ~/.local/bin/ksp-op
grep -q '.local/bin' ~/.zshrc || echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
source ~/.zshrc
```

> **Linux note:** write the `PATH` line into `~/.bashrc` instead of `~/.zshrc`
> if `bash` is your shell — `grep -q '.local/bin' ~/.bashrc || echo …`. The
> rest is identical.

Two symlinks, because `ksp` and `ksp-op` are separate binaries and neither is a
subcommand of the other. A **debug** build (drop `--release`) is faster to
compile and slower to run; either works.

Both symlinks break after `cargo clean`. `ksp version` then says
`no such file or directory`, which means the build was cleaned, not that the
`PATH` is wrong. The toolchain is pinned by `rust-toolchain.toml`.

---

## Going further

Everything deliberately left out of this page:

- **[`docs/keyspout-design-spec.md`](docs/keyspout-design-spec.md)** — the
  normative design. §0 wins over every other section.
- **[`DEVELOPMENT.md`](DEVELOPMENT.md)** — toolchain, the Valkey/RustFS/Garage
  services, and where the plan's API differs from the real one.
- **`ksp status`** — the full capability matrix for this host, and every
  configuration refusal it can report.

---

# The original walkthrough

Everything from here to the end of the manual is the original two-account
walkthrough, retained verbatim while the chapters above are written. When a
chapter above is complete, its content moves up; nothing below is altered until
its replacement exists.

# Quickstart - macOS and Linux

Two UNIX accounts, a configured host, a proven sweeper, an enrolled user and
agent, and a secret delivered to a child process — first as a sealed copy, then
through a signed grant with no copy at all. Eight steps, each with the commands, a
diagram and the output to expect.

**The commands are the same on both platforms.** This page was written and run
on macOS (aarch64); every step also runs on Linux, and the handful of places
where the two differ are marked with a **Linux** note and collected in
[Where Linux differs](#where-linux-differs). Outputs are verbatim except where a
key, fingerprint or path is elided as `…`.

**This page is the shortest path to a working deployment.** The reasoning
behind each step — why the sweeper gate exists, what the exit codes mean, how
the audit log is structured, what each platform cannot prove — is in
[`docs/keyspout-design-spec.md`](docs/keyspout-design-spec.md), not here.

## Two ways through this

**`ksp-op` is the short one.** It runs the steps below in their load-bearing
order, as the right account, with the modes the layout needs:

```bash
sudo ksp-op setup          # prints the delta, then asks; `--yes` applies without asking
sudo ksp-op setup apply    # prints the same delta, performs it, writes result-NNNN.json
ksp-op status              # binding: <you>
```

Then read [`QUICKSTART.md`](QUICKSTART.md), which is written around the binary.
Come back here when something refuses and you need to know why, or when you want
a step the tool does not perform — the sweeper is the main one.

**The steps below are the manual route: the same deployment, run by hand.** They
exist because `ksp-op` is not the only caller of `ksp`, and because a refusal only
makes sense if you know what the wrapped command was doing. Every step names the
account it runs as and the output to expect.

> **The tool does steps 1–8 in one run.** Where a step below shows an `asadmin`
> shell function or an explicit `sudo -u keyspout`, that is the manual equivalent
> of what `ksp-op` does for you. Read it either way.

## What you are building

```mermaid
flowchart LR
    subgraph admin["admin account: keyspout"]
        A1["admin signing key"]
        A2["policy and anchor"]
    end
    subgraph user["user account: you"]
        U1["sealed vault"]
        U2["your records"]
        U3["agent keys"]
    end
    subgraph store["store"]
        S1["sealed records"]
        S2["sweeper proofs"]
    end
    A1 -->|"signs"| A2
    A2 -->|"authorises delivery"| S1
    U1 -->|"unseals to read"| U2
    U2 -->|"shared copy"| S1
    S2 -->|"admits the lease"| S1
    U3 -->|"opens the token"| S1
```

The admin account holds the signing key and the policy. The user account holds
the vault, its records and its agents. `store` holds the sealed copies, and a
sweep proof is what allows a lease to exist at all.

## Before you start

```bash
ksp version
id -un
```

```
ksp 0.1.0
bruj0
```

If `ksp` is not found, see [Install](#install) at the end. It has a section per
platform, and one command gets you both binaries on each.

Set the deployment home and a helper for running commands as the admin
account. The deployment lives in the **admin** account's home, because that is
the account that owns the signing key:

```bash
# The admin account's home. macOS puts users under /Users; Linux under /home.
export KSP_ADMIN_HOME=/Users/keyspout
export KSP_HOME="$KSP_ADMIN_HOME/.ksp"
export KSP="$(command -v ksp)"
asadmin() { sudo -u keyspout -H env KSP_HOME="$KSP_HOME" LC_ALL=C "$KSP" "$@"; }
```

> **Linux note:** set `KSP_ADMIN_HOME=/home/keyspout` on the first line and every
> later command follows. `$KSP_ADMIN_HOME` is used wherever a path is needed, so
> there is one value to change rather than fifteen.

`asadmin` is a shell function, not part of `ksp`. It exists because the admin
commands must run as the `keyspout` account while your terminal is your own —
`sudo -u` alone would reset `PATH`, so `env` passes the absolute binary path
through.

**Which account runs what** follows from step 4's handover. The admin account
keeps the signing key and the policy; the user account gets the vault, its
agent keys and its own level. So `admin …` commands run as `keyspout` and
`secret …` / `agent …` commands run as you:

| Command group | Account | Why |
|---|---|---|
| `admin init`, `admin policy`, `admin put`, `admin list` | `keyspout` | needs the admin signing key, mode `0700` |
| `secret set`, `secret get`, `agent enroll`, `secret share` | you | needs the vault and `agent/`, handed to you in step 4 |
| `status`, `audit verify`, `backend list` | either | reads public material and your own roots |

Everything below runs in **one shell**. Keep it open: `$KSP_HOME`, `$KSP`,
`$USER_ID` and `$AGENT` are carried between steps.

---

## 1. Create the two accounts

A Keyspout deployment always has an admin account and a user account, and the
boundary between them is filesystem permissions — so they must be different
UNIX accounts.

```mermaid
sequenceDiagram
    autonumber
    participant You as You, with sudo
    participant DS as Directory Service
    participant FS as Filesystem
    You->>DS: sysadminctl -addUser keyspout -UID 502
    DS-->>You: uid 502 keyspout, gid 20 staff
    You->>FS: mkdir /Users/keyspout/.ksp
    You->>FS: chown keyspout staff
    You->>FS: chmod 711
    FS-->>You: owned by keyspout, traversable only
    Note over You,FS: your own account is the user principal
```

Create the admin account. `sysadminctl` is Apple's supported tool; it sets every
attribute and provisions the home directory.

```bash
ls -ld /Users/keyspout 2>/dev/null && sudo rm -rf /Users/keyspout
sudo sysadminctl -addUser keyspout \
  -UID 502 -GID 20 -shell /bin/zsh -home /Users/keyspout
```

```
2026-11-12 19:22:04.829 sysadminctl[97803]: Creating user keyspout...
2026-11-12 19:22:05.112 sysadminctl[97803]: User keyspout created
```

Verify it resolves by name. A record with no `UniqueID` does not, and that is
the failure `chown` reports as `illegal user name`:

```bash
id keyspout
```

```
uid=502(keyspout) gid=20(staff) groups=20(staff),12(everyone),61(localaccounts),…
```

Give it a home for the deployment, with the mode the layout expects:

```bash
sudo mkdir -p "$KSP_HOME"
sudo chown -R keyspout:staff "$KSP_HOME"
sudo chmod 711 "$KSP_HOME"
```

`0711` lets another principal traverse a known path without enumerating it.
`mkdir` gives `0755`, which `ksp status` reports as drift.

**The two accounts must share a group, and `-GID 20` is what does it.** The store
holds files at `0640` and directories at `0750` in that group: a publication's
token, the ledgers and the store's level roots are readable by the group and by
nobody else. On macOS every ordinary account is in `staff` (gid 20), so the two
accounts share it without anything further. On Linux a `useradd` that gives the
admin its own group leaves the user outside it, and the failure is confusing: the
admin publishes a token, and the user's `secret share --policy` reports that no
token was ever issued.

> **Use `sysadminctl`, not `dscl`, to create an account.** `dscl` takes one
> attribute per call, so several attributes in one `-create` collapse into the
> *value* of the first, leaving the account with no `UniqueID`.

> **Linux note:** the three commands above become one `useradd`, and the home is
> created by the next block either way:
>
> ```bash
> sudo useradd -M -N -s /bin/sh -g "$(id -gn)" \
>   -K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0 keyspout
> id keyspout
> ```
>
> `-g "$(id -gn)"` is the Linux counterpart of `-GID 20`: it puts the admin in the
> **user's** group, which is the group the store is then created in. Leave it out
> and `useradd` gives the admin a group of its own, the two accounts share nothing,
> and the user cannot read the publication token her agent needs.
>
> `id` must print a uid before you go on, exactly as on a Mac. The rest of this
> step uses the same group name, so `chown -R keyspout:"$(id -gn)" "$KSP_HOME"`
> replaces the `keyspout:staff` above. `staff` does not exist on most Linux hosts,
> and `chown` to a group that does not exist fails, leaving the home owned by root.

---

## 2. Configure the host

`ksp init` probes the machine and writes the strongest capability configuration
it can satisfy. **On macOS this step is mandatory**: without it the secret
commands refuse with exit `7`.

```mermaid
sequenceDiagram
    autonumber
    participant You
    participant K as ksp
    participant Host as macOS kernel
    participant Cfg as config.toml
    You->>K: ksp init
    K->>Host: probe landlock, memfd_secret, mlock
    Host-->>K: landlock absent, memfd_secret absent, mlock present
    K->>Cfg: write adapters and requirement levels
    Cfg-->>You: mode 0600, plus what it cannot guarantee
    You->>K: ksp status
    K-->>You: confinement none, barrier weakened
```

```bash
asadmin init
```

```
wrote /Users/keyspout/.ksp/config.toml with mode 0600

# Keyspout capability configuration.
#
# Each capability names an ordered preference list. The first adapter this host
# provides is the one that runs. The requirement level says whether a run
# refuses when the capability cannot be established.

[confinement]
adapters = [
    "landlock",
    "portable_confinement",
]
requirement = "optional"

[memory_barrier]
adapters = [
    "memfd_secret",
    "sealed_memfd",
    "mlock",
]
requirement = "required"

what this configuration does not guarantee:
  path confinement: not established on this host (landlock: this host has no Landlock: the mechanism is Linux-only and this kernel does not provide it). The level written is optional, so a run continues without it.
  memory barrier: weakened, established by mlock. The run proceeds with a smaller guarantee than the capability names (memfd_secret: this host does not provide memfd_secret(2): the mechanism is Linux-only; sealed_memfd: this host does not provide memfd_create(2): the mechanism is Linux-only).
```

Confirm what the host actually established:

```bash
asadmin status | grep -E '^(confinement|barrier|platform):'
```

```
confinement: confinement unavailable (landlock not implemented by this kernel; SoftRequirement); adapter portable_confinement (none)
barrier:     barrier mlock (LimitMEMLOCK=infinity); adapter mlock (weakened)
platform:    macos
```

Two facts to carry forward, and they are the whole macOS story:

- **`none`** — a Mac has no Landlock, so a child process runs **unconfined**.
- **`weakened`** — `mlock` keeps key pages out of swap, but not out of the
  process's address space the way `memfd_secret` does.

> **Linux note:** both lines read differently there, because the mechanisms
> exist. `confinement` reports `enforced (landlock available (abi N))` and the
> file says `requirement = "required"` for it; `barrier` names `memfd_secret`
> rather than `mlock`. The command is the same; only the measurement differs.
> See [Where Linux differs](#2-the-requirement-level-ksp-init-writes).

**Widen the configuration so the second principal can read it:**

```bash
sudo chmod 0644 "$KSP_HOME/config.toml"
```

`ksp init` writes `0600`, which is right when one account runs everything. With
two accounts it is not: the user's `secret set`, `agent enroll` and `run` all read
this file, and she cannot open a `0600` file the admin owns. The guard objects to a
file another principal can **write** — that is the path that lowers the requirement
level — and not to one she can read, so `0644` is the shape the two-account
session is built on. The directory above it is `0711` and only the admin can write
that, which is what keeps the file the admin's.

Leave it at `0600` and the user's first command fails with
`the capability configuration … could not be read: Permission denied`.

A second `ksp init` changes nothing and exits `0`. Re-probing is
`ksp config init --force`.

### Where the store goes - and why you set no variable

The store is **inside the home**, at `$KSP_HOME/store`, created by `ksp` itself
on the first command that needs it. There is nothing to configure and no second
copy to keep in sync.

`KSP_STORE` still exists and still works, but **do not set it**. A configured
store root is *opened, never created*: point it at a directory that is not there
and the command refuses instead of quietly making an empty store that reads as
"no records". Measured:

```
ksp: the configured store root at /tmp/example is not a readable directory:
     create or mount it, or unset KSP_STORE to use this home's own store
ksp: refused (exit 7: the backend or the host layout cannot admit this lease)
```

Leave it unset and the store follows the home, which is what both steps 7 and 8
assume.

One more reason to leave it alone: a suite or a script that inherits an exported
`KSP_STORE` writes its records into whichever store that names. A run that
suddenly fails with paths escaping the root, or with `permission denied` on a
directory nobody in this session created, is usually this variable arriving from
a shell profile.

```bash
echo "${KSP_STORE:-unset}"     # must print `unset` before you go on
```

---

## 3. Initialise the deployment

This creates the admin signing key and names the vault. It runs as the admin
account, so the key belongs to the account that will use it.

```mermaid
sequenceDiagram
    autonumber
    participant You
    participant K as ksp, as keyspout
    participant FS as /Users/keyspout/.ksp
    You->>K: admin init --vault vault-1 --key-id keyspout
    K->>FS: admin/ signing key, mode 0700
    K->>FS: admin-anchor.cbor, mode 0644
    K->>FS: deployment.cbor, mode 0644
    FS-->>You: key_id, admin principal, user principal
    Note over You: capture the user UUID, the sweep scope needs it
```

```bash
asadmin admin init --vault vault-1 --user "$USER" --key-id keyspout
```

```
admin  key_id=keyspout  signing_key=c05784eb…c732ee  principal=736e3c4f-7543-4f62-9438-051cc313ba47  user=a1716261-f3c8-4f70-be0b-7f2f5081c559
```

Two UUIDs are printed and they are different things: `principal=` is the
**admin**, `user=` is the **user principal**. Capture the user one — step 5
builds the sweep scope from it:

```bash
USER_ID=a1716261-f3c8-4f70-be0b-7f2f5081c559
```

> Replace that with the UUID *your* run printed. `--user "$USER"` is a display
> name only: it is stored in `deployment.cbor` and never printed again. The
> identity is the UUID. `--key-id` names the admin signing key, which appears
> in the anchor and in every audit chain head.

---

## 4. Enrol the user

Enrolment writes the sealed vault, signs the policy naming the user's keys, and
binds the vault to the user's UNIX account.

```mermaid
sequenceDiagram
    autonumber
    participant You
    participant K as ksp, as root
    participant V as vault.cbor
    participant G as store group
    You->>K: admin user add --unix-user you
    K->>V: seal Ed25519 and X25519 keypairs under the password
    K->>V: chown to the user account
    K->>G: add the user to the store's group
    G-->>You: membership confirmed
    V-->>You: sealed, version 1
    Note over V: the password is not stored and cannot be reset
```

The password arrives on **stdin**, never in argv and never in a file. This step
needs **root**: it hands the vault to another account and edits a group. Type the
password when the command asks for it — the terminal prompt does not echo, and
nothing is written to disk.

```bash
sudo env KSP_HOME="$KSP_HOME" "$KSP" admin user add \
  --unix-user "$USER" \
  --signing-key-id "$USER-ed25519-1" \
  --recipient-key-id "$USER-x25519-1"
```

```
Vault password: 
admin user add: principal=a1716261-f3c8-4f70-be0b-7f2f5081c559
```

Two things to know about that prompt:

- **It reads stdin, and it will not wait on an open pipe.** A terminal works, and
  so does a closed pipe (`< /dev/null`); a pipe that never delivers is refused
  with `the password could not be read` rather than left hanging. So the same
  command accepts a password from a secret manager without a file:

  ```bash
  printf '%s' "$(vault read -field=password secret/keyspout)" | \
    sudo env KSP_HOME="$KSP_HOME" "$KSP" admin user add \
      --unix-user "$USER" \
      --signing-key-id "$USER-ed25519-1" \
      --recipient-key-id "$USER-x25519-1"
  ```

- **`sudo` does not change which stdin is read.** It passes the descriptor
  through, so the pipe above reaches `ksp` unchanged.

> **There is no password file in this quickstart, and you should not make one.**
> The step that used to create `$HOME/.ksp-password` and copy it to
> `$KSP_HOME/pw` is gone. A `0600` file holding the vault password is a second
> place the password lives, in a directory another account can traverse, and it
> buys nothing that typing once per command does not.
>
> The commands that used `--passphrase-file` now read stdin. Two of them cannot,
> and they say so: see [The two commands that still need a file](#the-two-commands-that-still-need-a-file)
> after step 5.

> The `--signing-key-id` and `--recipient-key-id` flags replace the CLI defaults
> `alice-ed25519-1` and `alice-x25519-1`, which are **not** derived from
> `--user`. They are labels that appear in the policy, in `token inspect` and in
> the audit chain head.

**The principal printed here is the one to keep.** For the *first* enrolment it
equals the `user=` UUID step 3 printed — `admin user add` adopts the provisional
principal rather than minting a second one, which is why the two match in the
run above. Every enrolment after the first gets a **new** principal, and the
deployment record keeps naming the first one, so `admin init`'s value is right
only until a second principal exists.

Either way the rule is the same: take the UUID from **this** command, and use it
wherever a grant or a scope names the user. Passing a principal the deployment
does not hold is refused by name:

```
ksp: the policy edge names user <uuid>, which this deployment does not hold: enrol her first
ksp: refused (exit 2: policy denied the operation)
```

Check it — the binding is what makes the two accounts real:

```bash
asadmin status | grep -E '^(binding|permissions):'
```

```
binding:     bruj0 (uid 501)
permissions: 16 protected roots match the layout
```

`binding:` names the user account that owns the vault. When no handover has run
the line reads `none — the vault belongs to whoever created it`, which for a
fresh two-account deployment means `ksp admin user add` was skipped or failed.
A deliberately single-account deployment runs the same handover against your
own account and prints the same `binding: <account>` line.

`sealed`, not `unlocked`: no session exists, and every read needs the password
again.

---

## 5. Set up the sweeper

A lease is a promise about when a copy stops being fetchable, so this build
refuses a lease until something has **proven** a cleanup runs. This step turns
that gate on, and it is the step people skip.

```mermaid
sequenceDiagram
    autonumber
    participant You
    participant K as ksp
    participant Arm as sweeper armings
    participant Proof as sweeper proofs
    You->>K: backend arm-sweep --interval 1h
    K->>Arm: record the schedule
    Arm-->>You: capability None, a declaration is not evidence
    You->>K: secret gc
    K->>Proof: signed proof that the sweep ran
    Proof-->>You: capability Scheduled, interval 3600s
    Note over Proof: now a 7200s lease is admissible
```

First, see the gate closed:

```bash
asadmin backend list
```

```
backend=file  capability=None  mechanism=no sweep proof has been written; a declaration is not evidence  cadence=none  retention=unknown
selectable: file, valkey (selected: file)
```

Record the schedule. The scope is built from the user UUID from step 3:

```bash
asadmin backend arm-sweep --interval 1h \
  --scope "p/vault-1/$USER_ID/agent-*" \
  --credential ksp-sweep --grant "delete:p/vault-1/$USER_ID/agent-*" \
  --identifier ksp-sweep.service --kind systemd
```

```
arming: backend=file  kind=systemd  identifier=ksp-sweep  interval=3600s  scope=p/vault-1/…/agent-*  credential=ksp-sweep  rights=delete:p/vault-1/…/agent-*  principal=…  recorded_at=1794924305  id=…

[Unit]
Description=Keyspout lease sweep (file, ksp-sweep)
After=network.target

[Service]
Type=oneshot
User=ksp-admin
# The armed job uses only this credential (FR-034): ksp-sweep
ExecStart=/usr/local/bin/ksp secret gc

[Timer]
OnUnitActiveSec=3600s
AccuracySec=1s

[Install]
WantedBy=timers.target
```

Naming `--kind systemd` prints the unit the schedule describes — that is the
"nothing was installed" note made concrete: you are handed the artifact, not a
running job. Omit `--kind` and the host's own default applies, which is `systemd`
on Linux and `launchd` on macOS; on macOS that means a property list rather than
the unit above.


Run the sweep once. **This is what writes the proof:**

```bash
asadmin secret gc
```

```
capability=Scheduled { interval: 3600s }  selected=0  removed=0  already_absent=0  not_yet_due=0  bound_reached=false  backlog=0
removed 0 of 0 expired lease(s) on this host; 0 were already absent; no armed record on this host has passed its deadline, which is not evidence that the store cleaned anything
```

It removed nothing because nothing was due. The proof says *the schedule ran*,
not *the store cleaned up*.

```bash
asadmin status | grep -E '^(capability|cadence|proven|minimum):'
```

```
capability:  Scheduled { interval: 3600s }
cadence:     3600s (declared)
proven:      3600s (proof age 0s)
minimum:     7200s (2 x the proven interval; MVP admission policy, not a timing promise)
```

`7200s` is the floor: `2 ×` the proven interval. It is admission policy, not a
promise that a copy dies at 7200 seconds.

> **`--kind systemd` on a Mac is correct.** The `file` backend's form of a
> periodic job is a systemd unit, so the *record* looks the same on both
> platforms. Nothing is installed: `ksp` prints the unit and says so twice.
>
> **Linux note:** `--kind systemd` is also Linux's *default*, so dropping the
> flag changes nothing there. On a Mac the default is `launchd`, which is why
> this step passes the flag explicitly. See
> [Where Linux differs](#1-the-scheduler-the-default-names).

### Or let the user run her own sweep

The admin's sweep needs a proof because it admits a lease. A **user's** sweep
bounds only her own copies, so it needs no proof and no admin key.

```mermaid
sequenceDiagram
    autonumber
    participant You
    participant K as ksp
    participant Job as launchd
    You->>K: arm-sweep --user-arming
    K-->>You: a plist running `secret gc --user-arming`
    You->>Job: launchctl load -w <plist>
    Job->>K: secret gc --user-arming (hourly)
    K-->>Job: her copies removed, signed by her
    Note over Job,K: no admin key is read
```

Record it, signed by your own key. The password comes from your terminal, as
everywhere else:

```bash
ksp backend arm-sweep --interval 1h \
  --scope "p/vault-1/$USER_ID/agent-*" \
  --credential ksp-user-sweep \
  --grant "delete:p/vault-1/$USER_ID/agent-*" \
  --identifier com.keyspout.user-sweep \
  --user-arming
```

The plist it prints names your sweep, not the admin's — and it names a
**passphrase file**:

```
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/ksp</string>
    <string>secret</string>
    <string>gc</string>
    <string>--user-arming</string>
    <string>--passphrase-file</string>
    <string>/Users/keyspout/.ksp/sweep.passphrase</string>
  </array>
```

**That path is not something this guide chose — `arm-sweep` puts it there.** The
artifact builder appends `--user-arming --passphrase-file {home}/sweep.passphrase`
to every user arming, because a `launchd` job has no terminal to prompt at. You
can see it in the source: `crates/ksp-backend/src/sweeper.rs`, `user_exec_arguments`
and `user_program_arguments_xml`.

So this is the one place a password file is structurally required, and the guide
should say what to do rather than leave you to invent it.

## The two commands that still need a file

Every interactive command in this quickstart now reads the password from stdin:
`admin user add`, `admin seal-vault`, `admin policy create`, `secret get`,
`secret rm`, `secret share`, `agent rotate`, `vault rekey`, `audit` and
`arm-sweep`. Two cannot:

| Command | Why stdin is unavailable |
| --- | --- |
| `secret set` | **stdin already carries the value.** The password has nowhere else to arrive, so `--passphrase-file` is required. Measured: `ksp: the value could not be read from the input: the value comes from stdin, and the password comes from --passphrase-file when stdin carries a value` |
| the scheduled sweep | a `launchd` job has no terminal, and `arm-sweep` writes `--passphrase-file {home}/sweep.passphrase` into the artifact itself |

Both are properties of the product, not of this document. Three ways to handle
them, best first:

**1. Do not use either one.** `admin put --own` stores a value and needs no
password at all, because it seals to the admin's *public* recipient key — it is
what step 8 uses. And step 5's **admin** sweep needs no file either: run
`asadmin backend arm-sweep` without `--user-arming` and the artifact carries no
password. Both are the ordinary path; the user-arming variant exists so a user
can sweep her own copies without the admin key, and it is optional.

**2. Keep the password in something that is already a secret store.** A file is
required, but nothing says the file must hold the password at rest. Use a FIFO
or a process substitution whose writer is your password manager:

```bash
# a passphrase "file" that is a pipe, not a document on disk
mkfifo "$KSP_HOME/sweep.passphrase"
chmod 600 "$KSP_HOME/sweep.passphrase"

# the job reads it every run; this is the process that answers
while :; do
  printf '%s\n' "$(vault read -field=password secret/keyspout)" > "$KSP_HOME/sweep.passphrase"
done &
```

This is more machinery than most operators want, and a FIFO that outlives its
writer blocks the job rather than failing it — so only take this route if a
plaintext file is unacceptable for your threat model.

**3. Accept a `0600` file and remove it when you are done testing.** For a
development deployment that is a reasonable trade; write it, use it, delete it:

```bash
umask 077
read -rs "?vault password: " PW
printf '%s' "$PW" > "$KSP_HOME/sweep.passphrase"
unset PW
chmod 600 "$KSP_HOME/sweep.passphrase"
```

Then load the plist:

```bash
# save the printed plist, then:
launchctl load -w ~/Library/LaunchAgents/com.keyspout.user-sweep.plist
```

Whichever route you take, the job still runs with no admin key present — verified
by deleting `admin/*.cbor` and watching it remove a due copy anyway.

---

## 6. Enrol the agent and store a secret

An agent gets two independent keypairs of its own — it is not a copy of the
user's.

```mermaid
sequenceDiagram
    autonumber
    participant You
    participant K as ksp
    participant Agent as agent key file
    participant Store as store
    You->>K: agent enroll --agent laptop
    K->>Agent: Ed25519 and X25519 private halves, 0600 in a 0700 root
    Agent-->>You: principal UUID and fingerprint
    You->>K: secret set s1, value on stdin
    K->>Store: sealed to the user recipient key
    Store-->>You: s1 level user version 1
    Note over You: confirm the fingerprint out of band before trusting the agent
```

```bash
ksp agent enroll --agent "$USER-laptop"
ksp principal list
```

```
agent:7975116e-1677-466d-8997-ea11b8ab87cd  signing_key_id=7975116e-…-ed25519-1  signing_key=e0db84ff…d060  recipient_key_id=7975116e-…-x25519-1  recipient_key=e0db84ff…c834  fingerprint=e5f6c426…b1ec2
9a41e728-dcba-4fec-81eb-446d6396bd6c  role=user   name=bruj0  account=bruj0  signing=bruj0-ed25519-1
```

Enrol prints the agent's UUID and fingerprint on one labelled line, and
`principal list` prints the user principal's UUID as the first field of its row.
A shell that needs either as a bare value reads it from `--json`; a person
reading the screen takes the UUID from the first field of the line, which is where
both commands put it.

The display name is metadata; the **UUID** is the identity, and every later
command takes it. The **fingerprint** is what you confirm out of band.

Store a secret. The **value** arrives on stdin, so the password cannot — this is
the one interactive command where `--passphrase-file` is required rather than
optional (see [The two commands that still need a file](#the-two-commands-that-still-need-a-file)):

```bash
umask 077
read -rs "?vault password: " PW
printf '%s' "$PW" > "$KSP_HOME/value.pw"
unset PW
chmod 600 "$KSP_HOME/value.pw"

printf 's3cr3t-value-1' | ksp secret set s1 --name db_password \
  --passphrase-file "$KSP_HOME/value.pw"
rm -f "$KSP_HOME/value.pw"        # gone before you read the output
```

```
s1  level=user  version=1
```

Why the file exists at all: stdin already carries the *value*, and `ksp` refuses
to guess which half of a stream is which. The `rm` immediately after is not
decoration — the file exists for exactly one command.

Reading it back needs no file, because stdin is free:

```bash
ksp secret get s1 --reveal
```

```
db_password	s3cr3t-value-1
```

The prompt does not echo, and `get` without `--reveal` prints `db_password	••••`.

`get` without `--reveal` prints `db_password	••••`.

---

## 7. Share it and run it

`share` copies the record to the agent's level and seals it to that agent's
recipient key. `run` hands the value to a child through its environment.

```mermaid
sequenceDiagram
    autonumber
    participant You
    participant K as ksp
    participant Store as store agent level
    participant Child as child process
    You->>K: admin policy --agent ID --secret s1
    K-->>You: admin policy ok
    You->>K: secret share s1 --ttl 7200
    K->>Store: agent-level copy, sealed to the agent key
    Store-->>You: s1 level agent version 1
    You->>K: run --token t.ksp --env DB_PASSWORD
    K->>Child: environment, never argv
    Child-->>You: s3cr3t-value-1
    Note over K,Child: --consume deletes the version after the child runs
```

Grant the agent permission first — a grant is a policy statement, not a
delivery:

```bash
asadmin admin policy --agent "$AGENT" --secret s1
```

```
policy:      revision=2  merged
added:       agents=7975116e-…  secrets=s1
removed:     agents=none  secrets=none
grants not named here were kept; pass --replace to withdraw them
```

The report is the read-back: a write **merges** by default and says what it
added. `--replace` writes the whole set and withdraws every grant the call does
not name, which is the only way to drop several at once. To drop one and keep the
decision on record, use `admin revoke` — or, for a grant made by the policy-scoped
surface in step 8, `admin policy delete`.

Now the share. `7200` is admitted because step 5 proved a `3600s` cadence. The
password comes from your terminal — no file:

```bash
ksp secret share s1 --agent "$AGENT" --name db_password \
  --out "$KSP_HOME/token.ksp" --ttl 7200
```

```
s1  level=agent-7975116e-1677-466d-8997-ea11b8ab87cd  version=1
```

Inspect it — no key and no value, only the scope, the expiry and the key IDs:

```bash
ksp token inspect --token "$KSP_HOME/token.ksp"
```

```
jti=s1-7975116e-…-1  agent=7975116e-…  level=agent-7975116e-…  expires_at=1794516301
issuer=bruj0-ed25519-1  agent_signing_key=7975116e-…-ed25519-1  agent_recipient_key=7975116e-…-x25519-1
s1  level=agent-7975116e-…  version=1
```

Run it:

```bash
ksp run --token "$KSP_HOME/token.ksp" --env DB_PASSWORD -- /usr/bin/printenv DB_PASSWORD
```

```
ksp: no path confinement is enforced on this host: the path confinement capability is `optional` and nothing could be established, so the child runs unconfined
s3cr3t-value-1
```

That first line is the macOS disclosure from step 2, printed on **stderr**
before the child starts. It is not a warning to ignore; it is the guarantee the
host could not give.

`--consume` adds the deletion: retrieve, decrypt, hand to the child, delete the
exact version, report.

```bash
ksp run --consume --token "$KSP_HOME/token.ksp" --env DB_PASSWORD -- /usr/bin/printenv DB_PASSWORD
asadmin admin list
ksp run --token "$KSP_HOME/token.ksp" --env DB_PASSWORD -- /usr/bin/printenv DB_PASSWORD
```

```
s3cr3t-value-1
s1  level=user  version=1
ksp: refused (exit 6: key material is missing or unreadable)
```

Only the user's own copy is left, so the second run cannot find the version.
A copy taken before the consume still opens — the system cannot recall it, and
nothing above claims otherwise.

Finally, check the log each step appended to:

```bash
asadmin audit verify
```

```
audit verify: segments=3  records=4  valid=4  revoked=0  unpinned=0  mismatch=0  invalid=0  unreadable=1  chain=unbroken
head 736e3c4f-…/keyspout=3945dba9…
head a1716261-…/7975116e-…-ed25519-1=3c6b6caf…
head a1716261-…/bruj0-ed25519-1=c49a74e6…
note: could not read audit/a1716261-…: the audit segment could not be read: …/audit/a1716261-…
note: completeness unknown: no head digest was supplied from outside the log, so a deleted tail verifies exactly like a whole one
note: 1 entr(ies) could not be read, so this run did not check every record
ksp: refused (exit 12: the audit log did not verify; the report names the finding)
```

One head per writer. **`unreadable=1` is the other account's chain**, and in a
two-account deployment it is expected: each principal's chain directory is `0700`
and belongs to that principal, so the admin can read its own segment and not the
user's. `chain=unbroken` is the verdict on what it could read.

The exit code is `12` because a segment it could not read means it did not check
every record. Run it as the other account and the count moves with you; neither
run is a global verdict, and both say so. Completeness stays unknown either way,
because no head arrived from outside the log.

**Each principal verifies its own chains.** `asadmin audit verify` covers the
admin's; `ksp audit verify` run as the user covers hers and reports the admin's as
unreadable. Read `valid` beside `unreadable`: a non-zero `unreadable` with
`invalid=0` means "not mine to read", not "corrupt".

---

## 8. Deliver through a signed grant, with no copy

Steps 6 and 7 made a **copy**: an agent-level record sealed to that agent's key.
This step delivers a value with no copy at all. The admin publishes one sealed
entry, signs a grant, and mints the token the grant authorises; the user exports
that token without a password; the agent opens the publication with its own key.

```mermaid
sequenceDiagram
    autonumber
    participant Admin as admin, as keyspout
    participant K as ksp
    participant Pub as granted level
    participant You
    participant Agent
    Admin->>K: admin seal-vault
    K->>Pub: the vault every entry's content key is sealed to
    Admin->>K: admin put published --own
    K->>Pub: the admin's own record, the plaintext source
    Admin->>K: admin policy create --user … --agent …
    K->>Pub: publication entry, sealed to that agent
    K-->>Admin: policy id, and the delivery token
    You->>K: secret share published --policy ID
    K-->>You: the token, keyless: no password and no key
    You->>Agent: hand over the token
    Agent->>K: run --token … --env VAR
    K->>Agent: opens the publication with its own key
```

The admin's vault is what every publication entry's content key is sealed to, so it
comes first, and there is one per deployment:

```bash
asadmin admin seal-vault
```
```
admin seal-vault: principal=736e3c4f-7543-4f62-9438-051cc313ba47
```

Then the record the publication is made from. `--own` seals it at the **admin's**
own principal, to her own vault. A record sealed to the user cannot be opened by the
admin, so a policy whose only source was that record has no plaintext to publish.
`--own` needs no password at all: the value arrives on stdin, and the record is
sealed to the admin's *public* recipient key.

```bash
printf 'value-the-admin-publishes' | \
  sudo -u keyspout -H env KSP_HOME="$KSP_HOME" "$KSP" admin put published --name published --own
```
```
admin/published  level=admin  version=1
```

Sign one grant. This step does open the admin vault, because the publication
entry's content key is sealed to it:

```bash
asadmin admin policy create --user "$USER_ID" --secret published --version 1 \
  --agent "$AGENT" --json
```
```
{"agents":[{"identity":"7975116e-…","fingerprint":"e5f6c426…"}],"id":"a0e6819fb4dbad6a2924a76ab63d9c67","kind":"policy_edge","not_after":1797516483,"publication":"p/vault-1/736e3c4f-…/granted/published/1","revision":1,"state":"active","target":"agent:7975116e-…","tokens":[{"jti":"a0e6819f…-1","state":"live"}],"user":"a1716261-…","verified":true,"version":1}
{"kind":"confirmation","operation":"delivery token written to …/policies/a0e6819fb4dbad6a2924a76ab63d9c67.token"}
```

Capture the identifier it printed:

```bash
POLICY=a0e6819fb4dbad6a2924a76ab63d9c67
```

Export it as the user. **No password**, and nothing is decrypted: the token carries
a publication reference and no content key, so there is nothing for the user to
unlock.

```bash
ksp secret share published --policy "$POLICY" --out "$HOME/policy-token.ksp"
```
```
secret share published --policy a0e6819fb4dbad6a2924a76ab63d9c67 wrote /Users/you/policy-token.ksp: ok
```

`--policy` takes none of `--name`, `--uses`, `--ttl` or `--passphrase-file`. The
grant already fixed the secret, the agent and the window; there is no copy to lease
and no vault to open. Each refusal names the flag and the accepted form.

The agent runs it like any other token:

```bash
ksp run --token "$HOME/policy-token.ksp" --env KSP_POLICY_VALUE -- /usr/bin/printenv KSP_POLICY_VALUE
```
```
value-the-admin-publishes
```

`--consume` is refused here, and names the reason: a policy delivery has no
agent-level copy to delete. The publication stays, and the grant's window is the
only control.

Read the grant back:

```bash
asadmin admin policy show "$POLICY"
asadmin admin policy list
```
```
policy:      a0e6819fb4dbad6a2924a76ab63d9c67
revision:    1
user:        a1716261-f3c8-4f70-be0b-7f2f5081c559
secret:      published@1
target:      agent:7975116e-1677-466d-8997-ea11b8ab87cd (cryptographic)
state:       active
validity:    1794924483..1797516483
issuer:      verified against the pinned anchor
publication: p/vault-1/736e3c4f-…/granted/published/1
agent:       7975116e-…  name=<you>-laptop  signing=7975116e-…-ed25519-1  recipient=7975116e-…-x25519-1  fingerprint=e5f6c426…
token:       jti=a0e6819f…-1  expires_at=1797516483  state=live  remaining_uses=-
withdrawn:   no -- this policy is not recorded as withdrawn
last change: 1794924483
```
```
a0e6819fb4dbad6a2924a76ab63d9c67  user=a1716261-…  secret=published@1  mode=cryptographic  state=active  revision=1  tokens=1
1 of 1
```

`state` is the join, not a flag. The five values `list --state` accepts are
`active`, `expired`, `withdrawn`, `dangling` and `unverified`. `dangling` means a
link the grant names is gone — the publication, the agent's index entry or the
record version — and `state_reason` names which one. A grant whose publication is
missing reads `dangling`, never `active`: a grant that cannot deliver is not a
healthy grant. `unverified` is the one to look at twice: the edge is there, and
this host could not check the admin's signature over it.

`list` also tells you what it could not attribute. A row is a policy; an issuance
record that names a revision but no policy identifier cannot be counted against
one, and the note under the table says how many of those there are.

Three more verbs, once a grant exists:

```bash
asadmin admin policy update "$POLICY" --expires-at 1797519999   # move the window, no password
asadmin admin policy delete "$POLICY"                           # withdraw, remove, record
asadmin admin policy list --state active --limit 20             # filtered and bounded
```

`update` prints the same joined view at the next revision — `revision: 2` above —
so the read-back is the confirmation. `list` is bounded at `50` by default and
filters on `--user`, `--secret` and `--state`.

`--expires-at` needs no password because the entry is already sealed — the update
writes a token and a ledger row, not a new publication.

`delete` is the withdrawal, and it records the decision before it removes the
artifact, so an operator can tell a withdrawn grant from one that never existed:

```bash
asadmin admin policy delete "$POLICY"
```
```
policy:      a0e6819fb4dbad6a2924a76ab63d9c67
revision:    2
state:       withdrawn
issuer:      NOT verified against the pinned anchor: nothing below is evidence
reason:      the ledger records this withdrawal and the artifact is gone, which is what
             a withdrawal leaves behind: the decision stands, and the target it named is
             not in the record
withdrawn:   revision=2  actor=736e3c4f-…  at=1794925673
```

The read-back is honest about what is left: the edge is gone, so there is no
target to verify and no token to name. `list` keeps the row with
`state=withdrawn`, which is the difference between a grant that was withdrawn and
one that never existed. The next run refuses:

```
ksp: this host holds no grant with that policy id: it was never published here, or it has been withdrawn
ksp: refused (exit 2: policy denied the operation)
```

> **This is the flow that has no hidden copy.** Step 7's token carries a content
> key and a copy at the agent's level, and `--consume` deletes that copy. This
> token carries neither: the agent opens one entry, and the value stays available
> for as long as the grant's window and the publication both exist. Withdrawal stops
> the next run; it does not recall a value the agent already read.

---

## Everything else that does work

```bash
ksp secret rm s3cr3t-id-1                                 # one version, password on stdin
ksp secret purge-expired --limit 100                       # one batch, at most 100
ksp secret gc                                              # repeat until nothing is left
ksp admin list                                             # record paths, all levels
ksp admin audit                                            # acknowledgements and signed reports
printf 'hunter2' | ksp admin put s3cr3t-9 --name injected  # sealed to the user, no password
ksp agent rotate --agent "$AGENT" \
  --signing-key-id "$USER-laptop-ed25519-2" --recipient-key-id "$USER-laptop-x25519-2"
ksp vault rekey --threshold 2 --shares 3                   # new recovery phrase, password unchanged
ksp token list                                             # what this host minted
```

Two of these print their own limits, and both are worth reading once:

```
$ ksp secret purge-expired --limit 100
capability=Scheduled { interval: 3600s }  selected=0  removed=0  already_absent=0  not_yet_due=1  bound_reached=false  backlog=0
removed 0 of 0 expired lease(s) on this host; 0 were already absent
```

`capability` reads `Scheduled { interval: 3600s }` here because step 5 armed a
schedule; on a host that never armed one it reads `None` and the second line
explains that no sweep can remove anything. Either way the command reports what
it did — nothing — instead of claiming a cleanup, and exits `0` because the
command ran, not because anything expired.

`ksp token list` carries the same kind of limit:

```
$ ksp token list
s3cr3t-id-1-e5d83dfa-…-1  agent=e5d83dfa-…  secret=s3cr3t-id-1  version=1  deadline=1794104868  policy_rev=1  live
1 token(s) minted on this host; a token minted elsewhere is unknown here
```

It knows what this host wrote, and says so rather than implying a global view.

`ksp vault rekey` prints the phrase **after** the re-sealed vault is on disk, and
prints it once. Write it down before you close the terminal: the command replaces
the previous phrase, and it changes nothing about the password.
