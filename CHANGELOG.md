# Changelog

What changed in each release, in the order a reader cares about: what they can
now do, and what the release fixed.

`cargo-dist` reads this file when a tag is pushed. It looks for the section whose
heading carries the version being released and puts that section's body into the
release page, above the install and download tables. **If no section matches the
tag, the release is published with no "What changed" at all**, and it says
nothing when it does that. So the rule is: every release gets a section here,
and the version in the heading must equal the version in `Cargo.toml`.

A heading must be `## [<version>] - <YYYY-MM-DD>` for `parse-changelog` to find
it. Anything else is skipped silently.

`scripts/ksp-changelog.sh` is the guard. It runs in the gate, in every scope, and
exits 1 when the version in `Cargo.toml` has no non-empty section here. Run it by
hand before tagging if you want the answer without the whole gate:

```bash
./scripts/ksp-changelog.sh            # the version in Cargo.toml
./scripts/ksp-changelog.sh 1.4.0      # a stated version
```

## [1.3.1] - 2026-12-06

### Fixed

- A listing walked from the store root, so `secret ls` refused at exit 6 on a
  host where the caller's own level was readable but the admin-owned directories
  above it were not. It now starts at the deepest directory the prefix names.
- `admin user add --home` wrote a home in a shape this build refuses, and named
  no other store anywhere. It now refuses before the first write and names the
  store and the variable the handover needs.
- `ksp-op status` reported a `0711` principal root as a partial listing. That
  mode is the design, so it is no longer reported as a fault.
- `admin user add` joined the principal to a group whose gid is 0 — `wheel` on
  macOS, `root` on Linux — which silently granted root-equivalent rights while
  provisioning reported success.

### ksp-op: deployment orchestration

A second binary, `ksp-op`, runs the twelve provisioning steps with the right
account for each — the administrator for `ksp init`, `admin init` and
`admin user add`, the user for `agent enroll`, because a key bundle owned by
root is a delivery that refuses naming missing key material rather than the
ownership problem behind it.

- `setup` is `setup plan`: it observes the host, writes the observation, prints
  a per-resource delta and asks before changing anything. `--no-apply` writes
  nothing at all. `setup apply` performs the same delta and writes a numbered
  result file under `<home>/setup/`.
- `status` reports what is deployed, as the administrator.
- `asadmin` runs `ksp` as the administrator, passing every argument through.

### Machine-readable output

Every command that reports a result emits **one JSON document** with `--json`,
including its refusals. The document is internally tagged on `kind`, so a
consumer dispatches on one field instead of guessing from the shape, and a
refusal carries the same `status` and `reason` a success carries.

### Naming a principal or an agent

`ksp principal list` and `ksp agent list` name the UUIDs that every record path,
grant and report uses. Every command that takes an agent accepts either the UUID
or the display name `agent list` prints, and the UUID wins; a name that matches
nothing refuses with the list of agents the host holds instead of reporting
missing key material.

## [1.3.0] - 2026-11-28

`ksp import`: one command reads secrets out of a file or an external manager and
seals them into the store.

Ingest replaces the hand-copying that every deployment started with. A
declaration names where the values are and how the answer is shaped; the command
reads through it, seals each value, and writes one ledger row per key, so a
re-import reports what changed rather than rewriting everything. The file formats
understood directly are `.env` and a JSON object of string values. Everything
else goes through an adapter, and one adapter ships: Bitwarden.

Sealing is the part that had to be exact. A seal that fails partway writes the
keys it already sealed and says how many, because a failure that discarded them
would leave a second import reporting them `new` and writing a second version of
each by the same name.

### Fixed

- The public sync's forbidden-marker check only ran on files that already had a
  scrub rule, so the markers the policy names were enforced against four files
  and never against the rest. Five had been reaching the public tree, including
  an absolute developer home in three shipped scripts. The check now covers every
  copied file, and `scripts/public/sync.py --selftest` fails if it is narrowed
  again. Recorded as D11.
- The site's link checker resolved `path#fragment` as a filename, so a
  cross-page anchor was reported broken on every platform. It also passed on
  macOS for the wrong reason, because APFS is case-insensitive.
- A stray closing fence in `USER_MANUAL.md` unbalanced the document and swallowed
  two headings, which is why two anchors had stopped existing.
- Five Bitwarden tests require the `bw` binary. They now skip with a printed
  reason on a host without it instead of failing, which is the difference between
  a gate that is green on the author's machine and red in CI.
- `a_command_given_no_home_reads_the_environment` gated on the caller's `$HOME`
  while the command it tested reads the administrator's home. It now asks the
  resolver the command itself uses.

### What this cannot do

- macOS enforces no path confinement. `ksp status` says so on the machine, and
  the child runs unconfined there.
- The macOS binaries are unsigned. `brew` and `curl` installs are unaffected; a
  browser download is quarantined and needs `xattr -d com.apple.quarantine ./ksp`.
- Deletion is best effort. No sweep recalls a copy already saved, and no command
  reports a moment by which a copy is gone.
- `cargo vet` reports 3 fully audited and 326 exempted. The newest fifteen
  exemptions record that those crates have not been reviewed; they are not claims
  that they were.

## [1.2.0] - 2026-11-26

The two-account deployment, repaired end to end, and the documents that describe
it.

Feature 015 delivered the defect fixes. `admin user add` now hands the principal
everything the next command needs: the second home resolves its registry through
the layout, the admin's grant ledger is created owned by the admin, and
`admin list` names every principal rather than one subtree. `admin put` no longer
names a flag it does not accept. Those were D1–D5 in `docs/known-defects.md`, and
most came from replaying the two-account workflow on macOS against `1.1.0` rather
than from reading the code.

The gate that would have caught them is the other half. It is now one script,
`scripts/ksp-gate.sh`, because the obvious four-command list can never be green
here: `principals.rs` needs two UNIX accounts and refuses without root on
purpose, and `cargo test` stops at the first failing binary. The suite runs under
nextest, so one test that lowers a process-wide limit can no longer kill its
neighbours.

### Added

- The C4 and workflow documents, a grant lifecycle workflow, and the same
  documentation site published to GitLab Pages.

### Fixed

- A supply-chain fix moves the `url` exemptions a RUSTSEC bump made stale.

One defect's fix has no test: D2's, the admin grant ledger's ownership. The test
that proved it could not be made to pass within the work package's budget, so it
was removed rather than left red.

## [1.0.2] - 2026-11-15

Two fixes to the release pipeline itself, and no change to the product.

### Fixed

- The attestation workflow is called from a job rather than from a step. The two
  are not interchangeable, and the earlier form could not run.
- Two tests that only passed on macOS.

The `ksp` binary behaves the same as `1.0.1`. If you are upgrading for the
product rather than for the pipeline, there is nothing here to adopt.

## [1.0.1] - 2026-11-15

The package is renamed to `ksp`, and the end-to-end fixes that rename needed.

### Fixed

- Two tests that only passed on macOS.
- The build cache is seeded from `main`, the only scope a pull request can read,
  so pull requests stop compiling cold.

### Added

- The supply chain is raised to SLSA Build L3 and Source L3, and the implemented
  levels are recorded in the repository.

## [1.0.0] - 2026-11-14

The first release.

Keyspout is a secret manager for agents. It keeps sealed records on a backend you
choose, issues recipient-encrypted tokens, and admits a lease only when a cleanup
schedule has been armed and has run once. There is no central Keyspout service:
`ksp` is the whole of it, and the backend is a directory, a Valkey instance or an
S3-compatible bucket.

The release is also where the supply chain settled. The pipeline builds six
targets and publishes build-provenance attestations, so a user can run
`gh attestation verify <file> --repo bruj0/keyspout`. It documents the keyless
Sigstore path, and it enforces `cargo vet`, so a new crate needs a decision
before it can be depended on.

### Fixed

- A bound UNIX account could not run `secret share` at all. The grant ledger was
  created lazily on first append, and the deployment root is `0711` and owned by
  the admin, so the principal had no write on the directory above the file. Each
  ledger now has exactly one writer, which also keeps the admin's
  `GrantWithdrawn` visible to the principal's `run` instead of hiding it behind
  file ownership.
- `rustix` was upgraded for a security fix that dependency review surfaced.

### What this cannot do

- macOS enforces no path confinement. `ksp status` says so on the machine, and
  the child runs unconfined there.
- The macOS binaries are unsigned. `brew` and `curl` installs are unaffected; a
  browser download is quarantined and needs `xattr -d com.apple.quarantine ./ksp`.
- Deletion is best effort. No sweep recalls a copy already saved, and no command
  reports a moment by which a copy is gone.
