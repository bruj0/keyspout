# Quickstart — `ksp-op`

Seven commands, a working two-account deployment. `ksp-op` wraps `ksp` so you do
not have to remember which command runs as which account, which `chmod` the
layout needs, or what order the deployment has to be built in.

It ships as a binary. A shell script of the same name does the same thing for an
install that predates it; both take the same verbs and print the same `home`
block, so the commands below work with either.

The long version — every command, the output it produced, and why each step
exists — is [`USER_MANUAL.md`](USER_MANUAL.md). Read this page first; go there
when something refuses and you need to know why.

## What you are building

```mermaid
flowchart LR
    subgraph admin["admin account: keyspout"]
        A1["signing key"]
        A2["sealed vault"]
    end
    subgraph you["your account"]
        U1["your vault"]
        U2["agent keys"]
    end
    subgraph store["store (inside the home)"]
        S1["sealed records"]
        S2["publications"]
    end
    A1 -->|"signs a grant"| S2
    A2 -->|"seals the publication"| S2
    U1 -->|"agent opens it"| S2
    S2 -->|"delivers"| U2
```

Two UNIX accounts and one store. The boundary between them is filesystem
permissions, which is why the script sets modes rather than asking you to.

## 1. Get the tool

Two binaries are needed. Check both:

```bash
ksp version
ksp-op help
```

```
ksp 1.3.0
ksp-op — deployment orchestration for a two-account Keyspout host
```

### If it is not installed

One command per platform:

```bash
# macOS, with Homebrew
brew trust bruj0/tap && brew install bruj0/tap/ksp

# macOS or Linux, without Homebrew
curl --proto '=https' --tlsv1.2 -LsSf \
  https://github.com/bruj0/keyspout/releases/latest/download/ksp-installer.sh | sh
```

The installer picks the build for your architecture, writes both binaries to
`$CARGO_HOME/bin` (`~/.cargo/bin` by default), and offers to add that directory
to your shell profile. Open a new shell, then run the two checks above again.

Two things to know:

- **The tap is `bruj0/tap`, and Homebrew 7 makes you trust it first.**
  `brew install ksp` does not find the formula, and dropping `brew trust` fails
  with `Refusing to load formula ... from untrusted tap`.
- **There is no `.deb` or `.rpm` yet.** Homebrew, the shell installer and the
  release tarballs are the channels that exist, and each ships both binaries.

The full list of channels, the Gatekeeper note for a browser download, and the
build-from-source route are under [Install](USER_MANUAL.md#install) in the
manual.

`ksp-op` takes a verb and the verb's own flags:

```
ksp-op setup [plan|apply] [--vault NAME] [--admin-account NAME] [--dry-run]
              [--yes] [--no-apply]
ksp-op status [--dry-run]
ksp-op reset [--yes] [--dry-run] [--purge-account]
ksp-op asadmin <ksp command…>   # run a command as the administrator account
ksp-op home                     # the paths and the two identifiers a caller needs
```

**Two binaries, two jobs.** A command you run as yourself is `ksp` — `ksp secret
share`, `ksp run`, `ksp principal list`. A command that needs the
administrator's keys is `ksp-op asadmin …`, because the administrator is a
**different UNIX account** and that is a privilege boundary, not a convenience.

**Prefer the binary.** The shell script is what `ksp-op` replaced, and the binary
is where every fix since has landed — D8, D9 and D10 all live in Rust code the
script does not share. The script still runs this walkthrough; it is not where new
work goes, and a checkout should use `target/debug/ksp-op` or an installed
`ksp-op`.

## 2. Set up

```bash
sudo ksp-op setup            # a plan: shows the delta first, then asks
```

**Answer the prompt only after reading the plan.** The whole resource table and its
summary are printed before `Apply this plan? [y/N]` appears, so `n` declines a
plan you have already seen. `--no-apply` prints the same plan and never asks;
`--yes` applies without asking.

**Run it with `sudo`.** It needs root to create the administrator's home, and the
steps that follow run as `keyspout` — so the tool hands the tree over to that
account before anything writes inside it.

**The `keyspout` account must exist first.** The command's first step reads where
that account's home is, and a host without the account has no answer:

```
ksp-op: the home of the administrator account `keyspout` could not be read, so
the deployment location is unknown: set KSP_HOME explicitly, or create the
account first
```

Create it, then run setup:

```bash
sudo sysadminctl -addUser keyspout -password - -shell /bin/zsh   # macOS
sudo useradd --create-home keyspout                              # Linux
```

Run as yourself without `sudo`, setup refuses at the first step that needs root
with the same sentence naming the account.

**It asks for your vault password twice** when you run it at a terminal: once for
the admin's vault (step 7), once to seal yours (step 8). A terminal is asked twice
on purpose, so a mistyped confirmation is caught at the step that needs it — not
replayed into both.

**From a script, supply it once on stdin.** Two sealed steps and one read is the
case that used to fail; it is fixed. Steps 7 and 8 share the first value a pipe
delivers:

```bash
sudo ksp-op setup --yes < /path/to/passphrase   # 0600, never argv; --yes answers the prompt
```

Never on the command line: argv is visible in `ps`, and there is no flag for it —
measured, `--passphrase-file` is refused. Then it does twelve things:

| Step | Runs as | What it does |
| --- | --- | --- |
| 1 | — | Checks the `keyspout` account exists (create it first, above) |
| 2 | — | Creates `~keyspout/.ksp` at `0711` |
| 3 | — | Provisions the layout: key root, enrolments, sweeper, store |
| 4 | root | Gives the tree to `keyspout` and records that owner, so the steps below can write |
| 5 | `keyspout` | Runs `ksp init` — the capability config |
| 6 | `keyspout` | Runs `ksp admin init` — the signing key, mode `0700` |
| 7 | `keyspout` | Runs `ksp admin seal-vault` — the key publications are sealed to |
| 8 | root | Runs `ksp admin user add` — **the handover**: your keys, your vault |
| 9 | root | Reconciles the layout record with the tree the handover changed |
| 10 | `keyspout` | Runs `chmod 0644 config.toml` — your commands read it |
| 11 | you | Runs `ksp agent enroll` — the key that opens a publication |
| 12 | `keyspout` | Reports the deployment |

**Step 8 is the one that makes it two-account.** It creates your Ed25519 and
X25519 keys, seals `vault.cbor` to them and chowns it to your account. Skip it —
or let it fail — and the deployment belongs to whoever created it and your
commands cannot read it: `ksp status` then reports `binding: none`, because no
handover ever named an account.

A deployment where step 8 *succeeded* reports `binding: <your account> (uid <n>)`
— the account name, not `none`. That line is the marker of the two-account
shape, and it is also what a deliberately single-account deployment prints, so
`binding:` proves the handover happened rather than how many accounts exist.

**Step 4 is not optional.** Steps 2 and 3 create the tree as whoever invoked the
tool, which under `sudo` is root. Without the handover, step 5 fails with
`the configuration … could not be written: Permission denied` — the deployment
would be owned by root and unreadable to the account that has to use it.

It also records the owner the handover set. The layout record stores the owner
each directory had **when it was created**, and every delivery checks that record
before it writes anything. A record left claiming root makes `ksp status` report
`permissions: 8 of 16 protected roots drifted`, and the first
`admin put` refuses with `no administrative write will touch a drifted layout`.
That is why the repair is part of this step and not a separate command you have
to remember.

**A deployment made before this fix needs one more `setup`.** Run the same command
again with a binary from after `1.3.0`; the step that reconciles the record is
idempotent, so it repairs the existing tree in place and creates nothing. Measured
on a host whose released-1.3.0 deployment reported `9 of 18 protected roots
drifted`: the re-run reported `17 protected roots match` and `admin put` then
succeeded.

A missing credential is a **readable refusal** rather than a prompt mid-run:

```
error: this step needs root and sudo would prompt.
  Run it by hand:  sudo ksp-op setup --yes            # applies without asking
  Or pre-authorise: sudo -v   # then re-run within the timeout
```

Pre-authorise with `sudo -v` and re-run, or run the whole thing under `sudo`.
Either way you type the password once.

Expected finish:

```
== done

== status
  binding:     bruj0 (uid 501)
  permissions: 16 protected roots match the layout
  confinement: confinement unavailable (…); adapter portable_confinement (none)
  barrier:     barrier mlock (…); adapter mlock (weakened)
  platform:    macos
```

`binding:` naming **you** is the proof the two-account handover worked. If it
reads `none`, step 8 did not run and you have a single-account deployment.

## 3. Look at it

```bash
ksp-op status
```

Prints the binding, the permission verdicts, the capability posture, the grants
and the records. It is the same `ksp status` you would run by hand, filtered to
the lines worth reading.

```bash
ksp-op home
```

```
KSP_HOME=/Users/keyspout/.ksp
KSP=/opt/homebrew/bin/ksp
KSP_ADMIN_HOME=/Users/keyspout
USER_ID=9a41e728-dcba-4fec-81eb-446d6396bd6c
AGENT=2bbb4400-12f0-4cd0-891b-737a66834ed1
POLICY_ID=0a541db08d5bacdf58e81748caccea9b
```

Six `KEY=value` lines, so a script can parse them, and one `eval` puts the two
identifiers a grant needs into your shell:

```bash
eval "$(ksp-op home | grep -E '^(USER_ID|AGENT)=')"
```

`USER_ID` is **your** principal — the one bound to your account — and `AGENT` is
the agent `setup` enrolled. `POLICY_ID` is empty until step 5 grants one. A
deployment that cannot answer the first two prints neither line rather than an
empty value, so an unset variable is a deployment that is not finished rather
than a UUID that happens to be blank.

Two things to notice: the deployment lives in the **admin's** home, and the store
is inside it at `$KSP_HOME/store`. There is no separate store path to configure.

**The home comes from the admin account, not from `$HOME`.** `ksp` alone falls
back to the caller's own home, which is right for a single-account deployment and
wrong here: it would build a two-account store inside your tree while naming
`keyspout` as its owner. If the admin account does not exist yet, `home` refuses
and says so rather than guessing.

## 4. Store a value

Values go in on stdin, never in argv. `admin put --own` needs **no password** —
it seals to the admin's public key — so this is the cheapest way to get a value
in:

```bash
printf 'my-secret-value' | ksp-op asadmin admin put my_secret --name my_secret --own
```

```
admin/my_secret  level=admin  version=1
```

Running a second time writes **version 2** and leaves version 1 in place.
Versions are never overwritten.

## 5. Grant it

A record is not a delivery. Granting it needs the two identifiers the deployment
made, and the passphrase, because `create` is the only step that mints a
publication.

The identifiers come from `home`, so set them once:

```bash
eval "$(ksp-op home | grep -E '^(USER_ID|AGENT)=')"
```

Then create the grant. It asks for the vault password, so type it at the prompt:

```bash
ksp-op asadmin admin policy create \
  --user "$USER_ID" --secret my_secret --version 1 --agent "$AGENT"
```

```
policy:      db4bf147ce57ebcb4503a3dac6ee5cc3
delivery token written to …/policies/db4bf147ce57ebcb4503a3dac6ee5cc3.token: ok
```

The grant's identifier is now in `home` too, so step 6 needs no lookup:

```bash
eval "$(ksp-op home | grep -E '^POLICY_ID=')"
```

That is the whole command. No JSON to parse, no directory to search, and no
`sudo` to write: `ksp-op asadmin` runs it as the administrator account for you.

If you want to see what the identifiers are, or you are granting from a script
that does not go through `home`, read the deployment directly. A plain `ksp`
looks in your own home, so point it at the deployment first:

```bash
export KSP_HOME="$(ksp-op home | sed -n 's/^KSP_HOME=//p')"
ksp principal list
```

```
1f196669-fff4-4a39-adab-27f4d7606e19  role=admin  name=-  account=-          signing=keyspout
9a41e728-dcba-4fec-81eb-446d6396bd6c  role=user   name=bruj0  account=bruj0  signing=bruj0-ed25519-1
```

The **user** row's first field is the value `--user` takes; the admin's `account=-`
is not a gap, it is why `ksp-op status` runs the policy read as the admin rather
than as you. You run `principal list` as yourself, with no elevated account,
because the registry is public material. `ksp agent list` prints the agent
identities the same way, one per line.

Granting the same `(user, secret, version, agent)` twice is refused — that is
what tells you it already exists:

```
ksp: the tuple is already granted by policy <id>: withdraw that edge before
     granting the same access again, and a re-grant after withdrawal mints a
     new identifier
```

## 6. Read it back

**One thing comes first, for a lease.** A lease — a copy minted by `ksp token
mint` — is only admitted once a sweep has **run once** and written a signed
proof. Until then the mint refuses:

```
ksp: no sweep proof exists under sweeper/proofs: nothing has proven this cleanup runs
ksp: refused (exit 7: the backend or the host layout cannot admit this lease)
```

That is the design, not a defect: a copy whose expiry nobody can prove is a copy
that never expires. A **policy delivery** — the route this walkthrough uses — is
not a lease: its only deadline is the grant's own window, so it needs no proof.
The sweep is armed here anyway, because the deployment needs it before its first
lease, and arming it now is one `secret gc` run:

```bash
eval "$(ksp-op home | grep -E '^(USER_ID|AGENT)=')"

ksp-op asadmin backend arm-sweep --interval 1h \
  --scope "p/vault-1/$USER_ID/agent-*" \
  --credential ksp-sweep --grant "delete:p/vault-1/$USER_ID/agent-*" \
  --identifier ksp-sweep.service --kind systemd

ksp-op asadmin secret gc
```

```
arming: backend=file  kind=systemd  identifier=ksp-sweep.service  interval=3600s  scope=p/vault-1/…/agent-*  …
capability=Scheduled { interval: 3600s }  selected=0  removed=0  …
```

`ksp status` now says `capability: Scheduled` and `minimum: 7200s`, which is
twice the proven interval.

**The deployment home is one variable.** The deployment lives in the
administrator's home, so every command you run as yourself needs to point at it:

```bash
export KSP_HOME="$(ksp-op home | sed -n 's/^KSP_HOME=//p')"
```

Without it `ksp` looks in your own home, finds no deployment, and refuses with
`no vault exists at this location`.

Now export the token. No password: the grant is already signed.

```bash
eval "$(ksp-op home | grep -E '^POLICY_ID=')"

ksp secret share my_secret --policy "$POLICY_ID" \
  --out ~/.ksp-tokens/my_secret.token
```

Then hand it to a child through its environment:

```bash
ksp run --token ~/.ksp-tokens/my_secret.token \
  --env MY_VALUE -- /bin/sh -c 'printf "len=%s\n" "${#MY_VALUE}"'
```

```
ksp: no path confinement is enforced on this host: … the child runs unconfined
len=15
```

`len=<n>` matching your value's length is the whole path proven: sealed, published,
exported, opened. The first line is the macOS disclosure from setup — it is the
guarantee the host could not give, not an error.

## 7. Start over

```bash
ksp-op reset
```

It refuses without `--yes`, and the refusal says why:

```
ksp-op: refusing to remove /Users/keyspout/.ksp without --yes.
This deletes the sealed store for vault 'vault-1', including every key in it.
Read the name back, then re-run with --yes.
```

Then:

```bash
ksp-op reset --dry-run    # what it would remove, and nothing else
ksp-op reset --yes        # remove the deployment and your tokens
ksp-op reset --yes --purge-account   # … and the admin account too
```

`reset` removes `$KSP_HOME`, `~/.ksp-tokens` and any loaded keyspout launchd job.
It does **not** touch a `KSP_STORE` export in your profile — that is yours to
remove, and the manual explains why it matters.

## Try it without a real host

`ksp-op` creates accounts and takes root, so trying it on the machine you use is
the wrong first step. A disposable macOS guest gives you the real thing — the
same `sysadminctl`, `dscl` and `launchctl` the product uses — and throws the
result away.

```bash
scripts/ksp-macos-vm.sh status      # is tart installed, is the guest up
scripts/ksp-macos-vm.sh provision   # clone, boot, and wait until it answers
scripts/ksp-macos-vm.sh copy-in     # git archive HEAD -> the guest's own disk
scripts/ksp-macos-vm.sh destroy     # throw the guest away; the image is cached
```

Then run the walkthrough, which asserts what it sees rather than printing a
transcript:

```bash
scripts/ksp-macos-vm.sh exec -- bash -lc \
  'export PATH=/Users/admin/bin:$PATH KSP_OP_BINARY=/Users/admin/bin/ksp-op; \
   cd /Users/admin/src/keyspout && ./scripts/ksp-op-walkthrough.sh --apply'
```

**`PATH` is not optional.** `ksp-op` runs `ksp` by name, and `sudo` resets `PATH`
for the steps it elevates, so a run without the guest's binary directory on
`PATH` refuses at step 5 with `env: ksp: No such file or directory` — a message
about the child, three steps after the cause. `scripts/ksp-macos-vm.sh exec`
takes no command of its own to fix this; the export has to be in the command.

Measured 2026-11-27 in a macOS 27.2 guest: **19 assertions across both halves —
11 read-only, 8 privileged — 0 failures.**
[`docs/ksp-op-walkthrough.md`](docs/ksp-op-walkthrough.md) records what each one
checks.

Three things about the guest are worth knowing before you start, because each
one reads as a different problem:

- **The image must be macOS 27.** `--provisioning-opts` needs a 27 *guest* as well
  as a 27 host. An older one accepts the flags, ignores them, and boots into
  Setup Assistant with no account — the symptom is that SSH never answers, with an
  empty log.
- **The account is `admin`, with `NOPASSWD`.** The stock image ships it and the
  provisioning API does not replace it.
- **The tree is copied in, never shared.** `chown` on a shared folder returns 0 and
  the reported owner does not change, so `ksp-op`'s post-`chown` check fails on a
  share — correctly, and against the wrong cause.

The Linux half is the existing VM: `scripts/ksp-guest-scratch.sh --apply` lays out
scratch on guest disk and prints the four variables, and `scripts/ksp-guest.sh`
exports them. `DEVELOPMENT.md` §2.4 says why.

## Which account runs what

| You want | Command | Runs as |
| --- | --- | --- |
| anything `admin …` | `ksp-op asadmin admin …` | `keyspout` |
| `secret …`, `agent …`, `principal …`, `run` | `ksp …` | you |
| `status`, `audit verify`, `backend list` | `ksp-op status`, or `ksp status` | whoever you are |

`ksp-op asadmin …` is `sudo -n -u keyspout …`, which never prompts.
If it refuses with `sudo: a password is required`, the admin half needs
authorising, or a root-only verb does — see the note under setup.

**Two commands need the deployment's home,** because the deployment lives in the
administrator's home and your own home holds nothing:

```bash
export KSP_HOME="$(ksp-op home | sed -n 's/^KSP_HOME=//p')"
```

`ksp-op asadmin` sets it for you; a plain `ksp` reads it from your shell.

## Where the state lives

```
~keyspout/.ksp/            0711  the deployment root, both accounts read through it
├── config.toml            0644  capability config
├── admin/                 0700  the admin signing key
├── admin-vault.cbor       0600  what every publication is sealed to
├── vault.cbor             0600  yours, handed over in step 8
├── agent/                 0775  yours — the agent's key bundles
├── enrolments/            0775  yours — one signed record per agent
└── store/                 0755  the store, inside the home
    └── p/vault-1/<principal>/…
```

**`KSP_STORE` is never set.** The store is `$KSP_HOME/store`; a configured root is
opened and never created, and pointing it elsewhere splits one deployment across
two paths. The script refuses to run with it set.

## Where to go next

- **Something refused.** [`USER_MANUAL.md`](USER_MANUAL.md) has the exit-code
  table and the reason behind each step.
- **You want the sweeper.** The manual's step 5 arms it. It is optional here
  because a policy grant does not need a sweep proof; only a **lease** does.
- **You want to know what the host cannot do.** `ksp-op status`
  reports the confinement and memory-barrier verdicts, and the manual says what
  each one means on macOS.
