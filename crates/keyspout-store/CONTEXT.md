---
context_name: "Keyspout store"
version: "1"
created: "2026-12-18T00:00:00+00:00"
updated: "2026-12-19T00:00:00+00:00"
---

# Keyspout store

Crate-local vocabulary for the on-disk store, its permissions and its private
write rules. Cross-crate product terms live in the root
[CONTEXT.md](../../CONTEXT.md).

## Language

**Personal Agent Directory**:
The private directory `agents/<name>/` that holds one Personal recipient.key. Existing flat keys remain readable until migration.
_Avoid_: shared vault directory
_Subsystems_: keyspout-store
_Relates to_: Agent (owns the key)
_Files_: crates/keyspout-store/src/lib.rs
_History_:
- 2026-12-24 (Personal isolation): Added a separate directory for each recipient.

**Private Tree**:
A Protected store tree owned by the Keyspout app: root `0711`, discovery marker `0644`, secret-bearing subdirectories `0700`, data files `0600`, with no symlinks or special files; only the public catalog/enrollment metadata paths may carry the exact public-read ACLs. There is no binary inside the store; both accounts run the single OS-level `ksp`.
_Avoid_: safe directory, secure folder
_Subsystems_: keyspout-store
_Files_: crates/keyspout-store/src/lib.rs
_Relates to_: Store, Store Lock, Platform ACL Probe
_History_:
- 2026-12-18 (crate-context): Term introduced for the store crate.
- 2026-12-19 (no-admin-quickstart): Root `0711` and marker `0644` let the Operator user read only the marker.
- 2026-12-19 (actor-vocabulary): Owned by the Keyspout app; the Operator reads only the marker.

**Platform ACL Probe**:
The store's platform adapter call that detects an extended ACL allow entry on a path; macOS runs `/bin/ls -lde`, other targets return one explicit unsupported-platform refusal.
_Avoid_: ACL check, ls probe
_Subsystems_: keyspout-store
_Files_: crates/keyspout-store/src/platform.rs
_Relates to_: Private Tree
_History_:
- 2026-12-19 (no-admin-quickstart): Term introduced when ACL inspection moved behind the platform adapter.

**Public Metadata ACL**:
The only extended ACL allowed in a Protected store: `group:everyone allow read` on `secrets/names-*.json` and `agents/*.enroll.json`, plus `group:everyone allow list,search` on the `secrets`, `secrets/personal` and `agents` directories.
_Avoid_: store ACL, shared permission
_Subsystems_: keyspout-store
_Files_: crates/keyspout-store/src/lib.rs, crates/keyspout-store/src/platform.rs
_Relates to_: Private Tree, Name Index, Agent Enrollment
_History_:
- 2026-12-19 (protected-sharing): Term introduced for the plaintext catalog and public enrollment metadata.

**Store Lock**:
The exclusive O_NOFOLLOW 0600 `store.lock` held while review decisions, share spending and other mutations serialize; dropping the guard removes it.
_Avoid_: mutex, lockfile
_Subsystems_: keyspout-store
_Files_: crates/keyspout-store/src/lib.rs
_Relates to_: Private Tree, Private Write
_History_:
- 2026-12-18 (crate-context): Term introduced for the store crate.

**Private Write**:
An atomic write that creates a unique O_NOFOLLOW sibling, fchmods 0600 on the opened descriptor, fsyncs data and parent, then renames and cleans a failed temporary.
_Avoid_: atomic save, write temp
_Subsystems_: keyspout-store
_Files_: crates/keyspout-store/src/lib.rs
_Relates to_: Store Lock, Private Tree
_History_:
- 2026-12-18 (crate-context): Term introduced for the store crate.

**Admission Window**:
The freshness rule for a sweep proof: age up to `2 * interval - 1` seconds is admitted and `2 * interval` or later is refused.
_Avoid_: grace period, proof TTL
_Subsystems_: keyspout-store
_Files_: crates/keyspout-store/src/lib.rs
_Relates to_: Proof, Sweep
_History_:
- 2026-12-18 (crate-context): Term introduced for the store crate.

**Sweep Schedule**:
The declared interval and command persisted in `sweeper/schedule.json`; configuration, not evidence that a sweep ran.
_Avoid_: cron schedule, cleanup timer
_Subsystems_: keyspout-store
_Files_: crates/keyspout-store/src/lib.rs
_Relates to_: Sweep, Sweep Job, Proof
_History_:
- 2026-12-18 (crate-context): Term introduced for the store crate.

**Proof File**:
The persisted `sweeper/proof.json` record of the interval, run time and removed paths from the last complete sweep.
_Avoid_: proof record, sweep certificate
_Subsystems_: keyspout-store
_Files_: crates/keyspout-store/src/lib.rs
_Relates to_: Proof, Sweep, Admission Window
_History_:
- 2026-12-18 (crate-context): Term introduced for the store crate.

## Relationships

- Every mutation of a **Private Tree** runs under a **Store Lock** and uses **Private Write** for file replacement.
- A **Public Metadata ACL** applies only to the catalog and enrollment files; every other ACL in the tree is refused.
- The **Sweep Schedule** declares when a **Sweep** should run; the **Proof File** records when it actually ran.
- **Admission Window** is the store's rule for accepting a **Proof File** as fresh enough for a **Share**.

## Flagged Ambiguities

- "proof" can mean the root domain concept or the on-disk file. Resolved: the concept is **Proof**; its persisted JSON file is **Proof File**.
- "schedule" can mean the root **Sweep Job** or the stored declaration. Resolved: the job is **Sweep Job**; the JSON declaration is **Sweep Schedule**.
