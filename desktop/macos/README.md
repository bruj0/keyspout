# Keyspout Operator and Vault for macOS

[Desktop manual](../../DESKTOP_MANUAL.md) · [Implementation guide](../../docs/desktop-architecture.md)

Both apps open on the Operator desktop. The paper plane icon opens Operator.
The lock icon opens Vault. Pin each app in the Dock if you use it often.
The Vault window sends its requests to an on-demand service that runs as
the standard account `keyspout`.

## Install the desktop apps

[Website](https://bruj0.net/keyspout/) · [Mac installation guide](https://bruj0.net/keyspout/docs/#desktop-setup)
· [Desktop walkthrough](https://bruj0.net/keyspout/docs/#desktop)

Install [Keyspout 2.0.0](https://github.com/bruj0/keyspout/releases/tag/v2.0.0), the stable release for macOS 14 or later.
Keep v1 vaults separate. These universal builds have ad hoc
signatures. Apple has not notarized them. Verify the SHA-256 and GitHub
provenance for the approved release before granting administrator access.
An unpublished local preview has only its local checksum. Keep Gatekeeper
enabled. Respect any managed-device restrictions.

- **Direct download**. Mount the [2.0.0 DMG](https://github.com/bruj0/keyspout/releases/download/v2.0.0/Keyspout-2.0.0-universal.dmg)
  and open **Keyspout.pkg**. No Homebrew or compiler is required.
- **Homebrew**. The desktop cask runs the same package with
  `brew install --cask bruj0/tap/keyspout`.
  `brew install bruj0/tap/ksp` installs the CLI alone. Choose one path.
  Unlink an existing formula before switching. Resolve any writable CLI
  parent directory with your administrator. Setup rejects unsafe permissions.

The package installs both bundles and the matching tools in
`/Library/KeyspoutSetup`. Terminal opens on the active desktop. If you cancel,
resume by running `/Library/KeyspoutSetup/Setup.command` on the intended
Operator desktop. Setup needs administrator privileges. It refuses to overwrite
another installation or CLI. Do not start a second setup while it is running.

For a new Protected installation, approve creation of a standard local
`keyspout` account at the explicit yes/no prompt. A negative answer leaves
the package staged without creating the account or vault. The account has no
interactive login password. A pre-existing account must be standard and own
its home. Administrator approval and the vault password are separate.
For a new vault, enter the password twice at the hidden prompts.
A valid existing binding keeps its data. The CLI lands at `/usr/local/bin/ksp`.
Operator runs under your login. The on-demand service runs as `keyspout`.
Open **Keyspout Operator** and **Keyspout Vault** in Applications.

### Check the installation and fix a missing sweep job

Run `/usr/local/bin/ksp --version` after setup. Expect `ksp 2.0.0`.
If `command -v ksp` points elsewhere, check your PATH before opening a vault.

Setup loads the hourly sweep job and checks that its first run succeeds.
If the proof goes stale, open **Vault → Maintenance → Run sweep now**.
To restore a missing job, sign in as the bound Operator and run
`/Library/KeyspoutSetup/Setup.command` with the matching 2.0.0 apps and CLI.
Setup keeps the vault and its interval. It enables automatic sweeps even
if the previous installer saved an opt-out. If setup reports a different
Operator, stop and check the account binding.

### Remove or replace the package

Quit both apps before removal. Use `brew uninstall --cask bruj0/tap/keyspout`
for the cask or `sudo /Library/KeyspoutSetup/remove.sh` for direct installation.
The helper preserves the CLI, vault and owner. Direct removal also retains
the setup files. Before installing a different version, archive the previous
root-owned staging folder and matching CLI outside the executable path.
Keep the existing owner and vault. Stop if the Operator binding differs.

### Build the universal image

Run these commands from a trusted checkout on a Mac. Use a new output
folder. Prepare the offline cache for both Darwin targets first.

```sh
rustup target add aarch64-apple-darwin x86_64-apple-darwin
cargo fetch --locked
npm ci --prefix web --no-audit --no-fund --ignore-scripts
bash desktop/macos/dmg.sh "$PWD/target/review-mac"
bash desktop/macos/verify-image.sh "$PWD"/target/review-mac/Keyspout-*-universal.dmg
```

The test helper mounts the image read-only and checks the package, staging
scripts, version, both CPU slices and local signatures. Test actual installation
on disposable macOS guests. Installing on a CI host could bind a real login.

## Build and install from source

Use a trusted local checkout on macOS 14 or later with the Rust toolchain,
macOS command-line tools, Python 3 and the project's web dependencies.
The guest checks ran on macOS 27.2. The build signs the apps locally and
does not need a Developer ID or notarization.

```sh
cd web && npm ci && cd ..
bash desktop/macos/build.sh "$PWD/target/macos-apps"
```

Install the matching `ksp` from the build in the trusted OS location
`/usr/local/bin/ksp`. For an existing installation, back up the old binary
before replacing it. The desktop installer checks both the binary and the
Protected account binding. It refuses to overwrite an existing desktop
installation. On a machine with a trusted root-owned /usr/local/bin, run

```sh
sudo install -m755 -o root -g wheel target/macos-apps/ksp /usr/local/bin/ksp
```

The standard account `keyspout` must exist. If the machine has no Protected
binding yet, run `sudo bash target/macos-apps/configure.sh OPERATOR_LOGIN`
in an administrator's Terminal on the Operator desktop. For a new vault, enter the new vault
password twice at the hidden prompts. This step uses the existing Protected
installer under the owner account and does not start a graphical login.

```sh
sudo bash target/macos-apps/install.sh OPERATOR_LOGIN
open -a "Keyspout Operator"
open -a "Keyspout Vault"
```

Replace `OPERATOR_LOGIN` with the bound login name. Use the same CLI and
app versions for both setup and daily use.

## Daily use

- In Operator, enroll an agent and review its status. Sign a request, wait
  for Vault to approve it, fetch the token, and select Run. Commands run under
  Operator. The app uses the console environment and does not source shell profiles.
- In Vault, unlock at the macOS password prompt. Check the recipient and
  request keys before approving an enrollment. Review a share before approving
  or denying it. The native confirmation uses the result from `ksp`.
- The desktop defaults to per-action authentication for a new vault. An
  existing explicit cache setting applies. The Vault prompts again for changes,
  approvals, recovery and reveals. Use Lock or close the window to end access.
- To import a local `.env`, choose a file or paste its contents into the clipboard
  and select **Preview .env from clipboard**. Review the names and confirm import.
  For Bitwarden, provision a trusted `bw` executable, unlock it for the owner
  account and enter the session in the native prompt. The CLI's existing Bitwarden
  login remains a prerequisite.
- For recovery, choose `/Users/Shared/Keyspout Recovery` or enter a path under
  the owner home outside hidden folders. Only the owner writes to the recovery folder. Confirm paths before authorization. A restore or migration
  stages a fresh copy. The existing CLI handles cutover. After Reset, close both
  apps, run the administrator configuration step, and reopen them.

The desktop session trusts the active console's input and display. A person
or app with control of that desktop can observe or interact with native
prompts. Keep agent processes away from macOS Accessibility, Input Monitoring
and Screen Recording permissions. Administrator access can bypass separation.

## Update or remove

Quit both apps. Run `sudo bash target/macos-apps/uninstall.sh`. The uninstaller
moves the desktop installation to a root-only archive and unregisters the
service. The CLI and vault data remain in place. Update the shared `ksp`
binary and install the matching apps together because the service pins their
signed code. Remove the old icons from the Dock if you no longer want them.

## Test

Run `bash desktop/macos/tests/run.sh ksp-desktop-TEST` against a running
dedicated clone of the Keyspout Tart guest. The wrapper archives the clone's
existing fixture and creates a synthetic vault. It refuses to run on the
shared guest. The guest bundles contain automation and are for the fixture
only. A local Bitwarden CLI fixture exercises the session and import contract.
