# Known defects

Defects in the product, recorded so a later agent can fix them without
re-deriving the investigation. Each entry states what is broken, how it was
observed, what it costs, what a fix has to satisfy, and whether it is open or
fixed.

This file is a work list, not a design document. The authority on what the
product *should* do is [`keyspout-design-spec.md`](keyspout-design-spec.md); an
entry here that contradicts the spec is a bug in this file.

**Status: current as of 2026-12-07, after feature 021 and its follow-up pass.**

Entries are removed when their fix is merged. The paragraphs below record what
went and where the proof lives, so a later agent can still see that the defect
happened and check that it has not come back.

**D12–D17 were found in 1.3.0 and are all fixed by `c3cda0b`.** Found on
2026-12-04 by following `QUICKSTART.md` on a live two-account macOS host: the
status command refused (D12), then printed nothing (D13), then the deployment it
described could not store a secret (D14), the repair for that left a file behind
(D15), the agent's key was written root-owned so no delivery could open it (D16),
and the token could not be written into a directory that did not exist (D17).
Feature 021 verified every proving test still exists and moved the entries here:

| Was | Fixed in | Verified by |
| --- | --- | --- |
| D12 — `ksp-op status` refused at step 2 on every correct deployment | `c3cda0b` | `status_reads_policies_through_the_admin_scope`, `a_reported_step_prints_its_report` |
| D13 — `ksp-op status` printed `ok` and discarded the report | `c3cda0b` | `status_steps_return_their_report` |
| D14 — a clean `ksp-op setup` left the layout drifted | `c3cda0b` | `setup_records_the_owner_the_handover_gave_the_tree`, `the_repair_runs_after_the_handover_on_every_run` |
| D15 — a re-run of `ksp-op setup` left the tree unable to store a secret | `c3cda0b` | `re_recording_the_handover_clears_the_drift_it_caused` |
| D16 — the agent's key was written root-owned | `c3cda0b` | `the_handover_is_recursive_and_files_are_restored` |
| D17 — a token could not be written into a directory that did not exist | `c3cda0b` | `a_token_creates_the_directory_it_is_written_into` |

The D14 and D16 repairs are why the quickstart's setup table is twelve steps.

**D6, D7, D18 and D19 were fixed by feature 021** (2026-12-06 to 2026-12-07).
Each was found by running the product rather than by reading it, and each
carries a test that fails without its fix:

| Was | Fixed in | Verified by |
| --- | --- | --- |
| D6 — `admin user add` joined the principal to a gid-0 group | `09ad4a9` | `a_root_equivalent_gid_is_refused_with_the_directory_and_the_group`, `an_unnamable_gid_zero_still_refuses` |
| D7 — a second home was written in a shape this build refuses | `40d07e6` | `a_handover_into_a_home_with_no_store_is_refused_naming_the_accepted_shape` |
| D18 — the docs claimed `binding: none` for the single-account shape | `416ce0b` | `every_fixed_defect_names_its_commit` (this file) |
| D19 — `secret ls` refused on a clean deployment | `aba594f` | `a_listing_does_not_need_to_read_the_directories_above_its_prefix` |

`ksp-op status` reporting a permission line (D21), `admin list` refusing there
(D22), the display name `agent pubkey` and `agent rotate` refuse (D24), and
`agent rotate`'s undocumented flags (D25) were found by walking the manual
after those fixes landed (`4957c5c`) and stay open below.

**D21, D22, D23, D24 and D25 were fixed by feature 021's follow-up pass**
(2026-12-07). Every one was found by running the product, and every fix carries a
test that fails without it:

| Was | Fixed in | Verified by |
| --- | --- | --- |
| D21 — `ksp-op status` reported a `0711` principal root as a partial listing | this pass | `a_principal_root_that_cannot_be_enumerated_is_not_reported_as_partial` |
| D22 — `admin list` refused on a fresh host | `aba594f` (D19's re-rooting); entry corrected and closed here | `a_listing_does_not_need_to_read_the_directories_above_its_prefix` |
| D23 — the manual carried a stale D19 marker | `4957c5c` | `every_fixed_defect_names_its_commit` (this file) |
| D24 — `agent pubkey` refused the display name `agent list` prints | this pass | `pubkey_resolves_a_display_name_to_the_same_fingerprint_as_the_uuid`, `an_unknown_agent_name_is_refused_with_the_agents_this_host_holds` |
| D25 — `agent rotate` refused a display name and needed two undocumented flags | this pass (name) + docs | `a_uuid_is_never_shadowed_by_a_display_name`; chapter 5 now shows both flags |

D22 is recorded separately because its entry was wrong rather than its code: it
was written against a build without `aba594f`, and two of its own claims came
from a missing `KSP_HOME`. The correction is in the commit that closes it, so a
reader can see what was believed and what was measured.

**D1–D5 were fixed and their entries removed.** They were the per-account-home
topology's provisioning failures and the two listing defects, all found on
2026-11-22 replaying the two-account workflow on macOS against `1.1.0`. Feature
015 fixed them in five work packages and they are now covered by tests:

| Was | Fixed in | Verified by |
| --- | --- | --- |
| D1 — the second home had no capability configuration | `eaa1dbf` | `crates/ksp/tests/handover.rs` |
| D2 — the admin's grant ledger was left owned by root | `eaa1dbf`, `fa80687` | **no test** — see below |
| D3 — `admin list` refused for the admin on every layout | `b70f4e0`, `7c3e27f` | `crates/ksp/tests/admin_list.rs` |
| D4 — `admin list` named one user, so it listed one subtree | `b70f4e0`, `9ed2c30` | `crates/ksp/tests/admin_list.rs` |
| D5 — `admin put` named a flag it does not accept | `db84951`, `750237d` | `crates/ksp/tests/refusals.rs` |

**D2's fix has no test.** The test that proved it walked the store the handover
writes and asserted the single `policy-events.jsonl` is owned by the admin; it
was removed during feature 015 because it could not be made to pass in budget.
A future change to `bind_principal_roots` or `admin_root_owner` can reintroduce
D2 silently and a green suite will not say otherwise. Restoring it means
provisioning with `--unix-user` and `--home` against **one shared store**, then
asserting both the ledger's ownership and that `admin policy create` exits 0.

**What they had in common is still worth knowing.** Every one of D1–D4 was a
provisioning step that did not hand over what the next command needed, and the
test that would have caught it is the one the repository does not have:
`USER_MANUAL.md` never passes `--home`, and the two suites that touch the
per-account-home topology assert *layout* — that a vault is in the right home,
that a registry is one file — rather than a delivery from a second home. That is
the shape to watch for in the entries that remain.

---

**D8–D11 were fixed and their entries removed**, all in `ksp-op` and the public
sync:

| Was | Fixed in | Verified by |
| --- | --- | --- |
| D8 — `ksp-op setup` ignored `KSP_HOME`, which its own `home` subcommand honours | `173e46c` | `every_command_reads_ksp_home_the_same_way` in `crates/ksp/src/bin/ksp-op/main.rs` |
| D9 — `setup` read the passphrase twice, so it could not run from a script | `173e46c` | **no test** — see below; measured in a macOS 27.2 guest |
| D10 — `setup` was not idempotent: two `SkipWhen` predicates named paths nothing writes | `173e46c` | `a_second_run_mutates_nothing`, proven by mutation |
| D11 — the public sync's marker check could only catch files it already rewrote | `6b7415a` | `python3.14 scripts/public/sync.py --selftest` |

**D9's fix has no test, for a reason worth keeping.** A test cannot set the
process's own stdin: `std::env::set_var` is unsafe in edition 2024 and this crate
denies `unsafe_code`. Proving it needs a `Command`-based integration test that
pipes a passphrase in, and the crate has no `tests/ksp_op.rs` yet. Until one
exists, a regression would show up only in the walkthrough that found the defect.

---

## What is *not* a defect

Three things that look like defects and are the design:

- **`file` is `None` until a sweep proof exists.** `ksp secret share` and
  `ksp token mint` refuse with exit `7` until a schedule is armed *and* has run
  once. After that a lease is admitted at `2 ×` the proven interval. This is
  conservative admission policy, not a gap.
- **A Mac enforces no path confinement.** macOS runs, discloses
  `confinement: … none`, and the child runs unconfined. The barrier falls back
  to `mlock`, reported `weakened`. Linux is where the enforced path is proven.
- **A home is `0711` and owned by the provisioning account.** The principal
  traverses it and cannot widen it. That is the boundary the handover works
  within — not the thing to change.

---

## D20 — `ksp import --to-principal` refuses while `--own` succeeds on a clean deployment

**Severity:** functional. The per-principal import form — the shape a team
uses to seed a user's subtree — refuses on a clean two-account host.
**Status:** open. Found 2026-12-06 during the user-manual restructure (feature
020, WP05), running the manual's chapter 2 import sequence in the macOS guest.

### What happened

`ksp import --help` documents `--to-principal <UUID>`
("Seal to this principal's key, in their subtree"). On a deployment
provisioned minutes earlier by `sudo ksp-op setup --yes` (twelve steps ok),
every invocation of that form refused:

```bash
export KSP_HOME=/Users/keyspout/.ksp
printf "IMPORTED_KEY=imported-value-1\n" > /tmp/test.env
USER_ID=$(ksp-op home | grep "^USER_ID=" | cut -d= -f2)
sudo -u keyspout -H env KSP_HOME=$KSP_HOME ksp import \
  --from-file /tmp/test.env --to-principal "$USER_ID"
```

printed

```
ksp: `IMPORTED_KEY` could not be sealed into this deployment: the store could
not be read to find the next version. 0 key(s) were written before it and are recorded,
so re-running the import reports them `unchanged` and adds only the rest
ksp: refused (exit 13: the invocation was malformed; the message names the accepted form)
```

In the same session, as the same account, with the same file:

```bash
sudo -u keyspout -H env KSP_HOME=$KSP_HOME ksp import \
  --from-file /tmp/test.env --own
```

succeeded:

```
records:   1 written
  IMPORTED_KEY                     new  v1
```

The run as the **user** account refuses earlier and differently (`the import
ledger … could not be written: Permission denied`), which is correct on this
shape — the ledger lives in the deployment home — but the admin-account
`--to-principal` refusal above is the divergence: the accepted invocation of
a documented flag cannot find a store it can read, while its sibling flag
can.

The refusal message also does not name the accepted form it promises: "could
not be read to find the next version" names no path, no permission and no
alternative.

### What it costs

`--to-principal` is how one operator seeds secrets into another principal's
subtree — exactly the multi-user shape the deployment exists for. It refuses
on a clean host, with a message that reads like a store-wide failure.

### What a fix has to satisfy

`--to-principal $uuid` on a healthy two-account store must seal the values
into the named principal's subtree, or refuse with a sentence that names the
real precondition it failed (which path, which permission, which
alternative). If the per-principal form is not supported on this backend,
the help text must not present it as the primary target form.

### Verified by

Reproduced three ways: as the user account (expected ledger refusal), as the
admin account with the password on stdin, and as the admin from a PTY — the
same store-read refusal each time, while `--own` succeeds between them. The
`.env` fixture is two lines, plain `KEY=value`.

---
## Reporting a new defect

Add an entry here with the five parts above: what happens, what it costs, what a
fix has to satisfy, how it was found, and whether it is open or fixed. A defect
without a "what a fix has to satisfy" is a complaint, and the next agent has to
start the investigation again.
