# WIRING: keyspout-store

## User Experience

This crate owns the private on-disk store under the root the caller supplies
(`KSP_HOME`, or `$HOME/.keyspout` resolved by the CLI). It creates directories
with mode `0700` and writes files with mode `0600` through a synced temporary
sibling and rename. It never includes a secret value in a listing or error.

- `Store::ensure` creates the directory tree; `Store::is_setup` reports
  whether `vault.json` exists.
- `read_vault`/`write_vault`, agent methods, record methods, ledger methods
  and schedule/proof methods are the only store operations.
- Invalid agent names, secret names and opaque ids are refused with
  `StoreError`; missing setup, missing secrets and corrupt JSON are refused
  with actionable errors.
- `admitted_interval(now)` requires a declared schedule and a sweep proof
  younger than `2 * interval_secs`; age `2I - 1` is admitted and `2I` is
  refused. `clear_proof` removes the old proof at sweep start.
- `Store::protected_at(root, keyspout_uid, operator_uid)` enforces a Protected
  tree: root `0711`, discovery marker `protected.json` `0644`, secret
  directories `0700`, data files `0600`, all owned by `keyspout_uid`, with no
  symlinks or special files. The only permitted extended ACLs are the
  `group:everyone allow read` on `secrets/names-*.json` and
  `agents/*.enroll.json` and `list,search` on `secrets`, `secrets/personal`
  and `agents`; other ACLs are refused. The ACL probe lives in `src/platform.rs`;
  other targets return an explicit unsupported-platform refusal.
  `validate_protected_tree`, `lock` and `ensure` refuse unsafe state rather
  than repairing it. `write_private` uses a unique temporary sibling with
  `O_NOFOLLOW`, descriptor `fchmod 0600`, data and directory fsync, then
  rename, and removes the temporary on failure. `write_plain_names`,
  `read_plain_names`, `write_agent_enrollment`, `read_agent_enrollment`,
  `list_agent_enrollments`, `remove_agent_enrollment` and
  `apply_public_metadata_acls` own the plaintext catalog and public
  enrollment metadata.

## Data Flow

The root layout is fixed here and nowhere else:

```text
$KSP_HOME/                          0711 in Protected, 0700 in Personal
  protected.json                    0644 Protected discovery marker
  vault.json                        wrapped vault content key, 0600
  agents/<name>/recipient.key                 Personal agent key pair JSON, 0600
  agents/<name>.enroll.json         public enrollment metadata, 0600, public read ACL
  secrets/names-<scope>.sealed      Personal sealed name index
  secrets/names-personal.json       Protected plaintext name index, 0600, public read ACL
  secrets/<scope>/<32-hex id>/<08 version>.rec
  imports/ledger.json               <scope>/<id> -> source string
  sweeper/schedule.json             { interval_secs, command }
  sweeper/proof.json                { interval_secs, ran_at, removed }
  sweeper/protected-sweep.log       0600 Protected sweep log
  shares/                           Personal share token files
  cli-reviews/                      keyspout CLI pinned reviews, 0700
  cli-decisions/                    keyspout CLI signed decisions, 0700
  cli-state/                        keyspout CLI terminal states, 0700
  backups/reset-<timestamp>.json    full reset backup, 0600
```

- `write_version` creates the opaque id's directory and writes a numbered
  `.rec`; `versions` lists ascending `.rec` numbers and `remove_records`
  removes every version for one opaque id.
- `write_names`/`read_names` store the sealed Personal name index.
  `write_plain_names`/`read_plain_names` store the Protected plaintext
  index with an exact public read ACL; `write_agent_enrollment` and the
  enrollment readers validate owner, mode and public ACL.
- `set_source`, `remove_source` and `source_of` maintain the import ledger
  keyed by `<scope>/<id>`.
- `write_schedule`/`read_schedule` and `write_proof`/`read_proof` persist
  the sweep contract and the last observed sweep.
- `write_private` writes a unique temporary sibling with `O_NOFOLLOW`,
  applies `fchmod 0600` through the open descriptor, syncs data and parent
  directory, then renames; failed writes clean the temporary and leave the
  old file intact. Corrupt JSON returns `StoreError::Corrupt`. Protected
  stores also hold `binding.json`, `cli-reviews/`, `cli-decisions/`,
  `cli-state/` and sweep files under the same private tree.

## State Ownership

`Store` owns only the root path and derives every child path from it; it
keeps no in-memory cache. The filesystem is the durable state: the vault
file, agent key files, sealed name index, record versions, import ledger,
scheduler files and shares directory. The CLI owns password acquisition and
process execution; this crate owns layout and file permissions. The scheduler
log path belongs to `keyspout-cli`'s launchd job, not to `Store`.

## Host Dependencies

Filesystem only. No network, process, terminal, environment or clock access
lives in this crate; callers pass paths and timestamps. Errors name the
affected path or the missing state.

## CDP Hooks

None. This crate renders no DOM and exposes no selectors.

## Verification

| Claim | Check |
|---|---|
| Store creates private directories and refuses invalid names/ids | `cargo test --workspace < /dev/null` (CLI e2e covers store creation) |
| Protected plaintext name index and public enrollment metadata keep their exact ACLs | `cargo test -p keyspout-cli --test source_scan`; `scripts/ksp-guest-protected-sharing-e2e.sh` |
| Versions and the name index survive the CLI workflow | `cargo test -p keyspout-cli --test e2e` |
| Proof admission refuses a missing or stale sweep | `cargo test -p keyspout-cli --test e2e`; `cargo test -p keyspout-store --test protected` |
| Protected tree refuses wide modes, symlinks and repairs; private writes clean failed temps | `cargo test -p keyspout-store --test protected`; `cargo test -p keyspout-cli` |
| ACL probe is isolated behind the platform adapter | `cargo test -p keyspout-cli --test source_scan` |
| Protected proof boundaries, clear-proof and invalid shape | `cargo test -p keyspout-store --test protected` (`admitted_interval`, `clear_proof`) |
| The UI service reads the same store through the CLI | `cargo test -p keyspout-cli --test ui` |

## Personal agent layout

Store::agent_path resolves the legacy file or the private recipient directory. Store::migrate_agent locks the store, verifies the identity and renames the legacy file. Both layouts can coexist for different names. Conflicts for one identity fail closed. Run the CLI regression legacy_key_move_preserves_identity_and_refuses_links.
