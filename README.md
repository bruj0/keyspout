<div align="center">

<img src="site/mark.svg" width="72" alt="">

<h1>Keyspout</h1>

**Give one agent one secret for one run.**

A local vault for macOS. Share secrets from the command line or use Operator and Vault on one desktop.

<p align="center">
  <a href="https://github.com/bruj0/keyspout/releases/latest"><img src="https://img.shields.io/github/v/release/bruj0/keyspout?style=for-the-badge&amp;logo=github&amp;label=release&amp;color=adee37" alt="Latest stable release"></a>
  <a href="https://github.com/bruj0/keyspout/releases"><img src="https://img.shields.io/github/downloads/bruj0/keyspout/total?style=for-the-badge&amp;color=1684ca" alt="Total release downloads"></a>
  <a href="https://github.com/bruj0/keyspout/actions/workflows/pages.yml"><img src="https://img.shields.io/github/actions/workflow/status/bruj0/keyspout/pages.yml?branch=main&amp;style=for-the-badge&amp;logo=githubactions&amp;logoColor=white&amp;label=website" alt="Website deployment status"></a>
  <br>
  <a href="#platforms"><img src="https://img.shields.io/badge/macOS-Apple%20Silicon%20%7C%20Intel-445776?logo=apple" alt="macOS on Apple Silicon and Intel"></a>
  <a href="https://bruj0.net/keyspout/docs/#binary"><img src="https://img.shields.io/badge/Homebrew-ksp-fbb040?logo=homebrew&amp;logoColor=white" alt="Homebrew formula for ksp"></a>
  <a href="https://github.com/bruj0/keyspout/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-646d82" alt="MIT license"></a>
</p>

[Mac apps](https://bruj0.net/keyspout/docs/#desktop) · [Website](https://bruj0.net/keyspout/) · [Documentation](https://bruj0.net/keyspout/docs/) · [Homebrew](https://bruj0.net/keyspout/docs/#binary) · [Releases](https://github.com/bruj0/keyspout/releases)

</div>

[![Keyspout Operator and Vault on a single Mac desktop](site/desktop/desktop.png)](https://bruj0.net/keyspout/docs/#desktop)

## Mac apps

Use both apps from your Operator login. The vault service runs under a separate standard account named `keyspout`. You can authorize a request without switching users.

- [**Keyspout Operator**](https://bruj0.net/keyspout/docs/#desktop-request) · Enroll an agent, sign a request and run a command with an approved token.
- [**Keyspout Vault**](https://bruj0.net/keyspout/docs/#desktop-vault) · Store secrets, compare fingerprints and approve or deny requests.

### Install both apps and the CLI

[Keyspout 2.0.0](https://github.com/bruj0/keyspout/releases/tag/v2.0.0) is the latest stable release. Choose one installation method.

[Download the universal DMG](https://github.com/bruj0/keyspout/releases/download/v2.0.0/Keyspout-2.0.0-universal.dmg) · [Setup guide](https://bruj0.net/keyspout/docs/#desktop-setup) · [Verify the build](https://github.com/bruj0/keyspout/blob/main/SECURITY.md)

On macOS 14 or later, open the disk image and run **Keyspout.pkg**. To use the same installer through Homebrew, run:

```sh
brew install --cask bruj0/tap/keyspout
```

Finish setup in Terminal. If prompted, approve creation of the standard `keyspout` account. Enter your new vault password twice at the hidden prompts. Open **Keyspout Operator** and **Keyspout Vault** in Applications.

After setup, run `/usr/local/bin/ksp --version`. Expect `ksp 2.0.0`. If you installed the apps, skip the CLI-only setup below.

> **Unnotarized Mac build.** Apple has not notarized this build. Verify the release before installation. Keep your v1 vault separate. Choose the CLI-only formula below if you do not need desktop apps.

## Contents

[Mac apps](#mac-apps) · [Quick start](#quick-start) · [Platforms](#platforms) · [Integrations](#integrations) · [Why Keyspout](#why-keyspout) · [How it works](#how-it-works) · [CLI reference](#cli-reference) · [Upgrading](#upgrading) · [Development](#development) · [Security](#security) · [License](#license)

## Quick start

Already installed the desktop apps? Skip this CLI-only setup and [enroll an agent](https://bruj0.net/keyspout/docs/#desktop-enroll).

> The CLI formula installs [Keyspout 2.0.0](https://github.com/bruj0/keyspout/releases/tag/v2.0.0), the latest stable release. Keep your v1 vault separate.

Read the [Homebrew guide](https://bruj0.net/keyspout/docs/#binary) first. Use a fresh macOS account for Personal mode.

```sh
brew install bruj0/tap/ksp
command -v ksp
ksp --version
```

Check for `ksp 2.0.0` before setup. If you see v1, stop and check your PATH.

```sh
ksp install --agent cursor
ksp status
```

Confirm only if the installer shows Personal. Enter your new vault password twice. Create a test value locally and give the cursor agent one use within an hour.

```sh
openssl rand -hex 16 | ksp secret set API_KEY
ksp share API_KEY --with cursor --for 1h --uses 1
```

Run a child process that checks for the value without printing it.

```sh
ksp run --token ~/.keyspout/shares/API_KEY-cursor.ksp -- sh -c 'test -n "$API_KEY" && echo Ready'
```

Expect **Ready**. The first run consumes the token. Repeat the command to check that the second run fails.

## Platforms

![Protected browser view of incoming requests](site/requests.png)

Start with Personal mode on macOS. Protected mode needs a separate standard account named `keyspout`. Both accounts use the same system binary.

## Integrations

Preview names with `ksp import --preview .env`. Review the list before you import. For Bitwarden, open the import view with `ksp ui` and check the scope before confirming.

## Why Keyspout

A build needs a registry token. Your project file also contains a database password. Share the registry token by name and keep the database password in the vault.

## How it works

The vault owner signs a token for the agent’s key. The token carries an expiry and a use limit. The CLI checks the token and gives the child process the named value in its environment.

### How secrets are protected

Personal mode shares an account with the agent. Protected mode keeps the vault under a separate account. The owner reviews signed requests. Secret names in the Protected catalog are visible to the Operator.

### Demo

Open `ksp ui` in the vault account to review requests. [Walk through both roles](https://bruj0.net/keyspout/docs/#protected).

## CLI reference

| Command | Purpose |
| --- | --- |
| `ksp status` | Check mode and sweep status |
| `ksp secret list` | List names and versions |
| `ksp share --help` | Choose a recipient and limits |
| `ksp token list` | Check Personal tokens |
| `ksp revoke --help` | Withdraw a token |
| `ksp sweep` | Refresh the sweep proof |
| `ksp ui` | Open the local interface |

## Upgrading

Keep a separate backup of your v1 vault. Wait for a tested migration guide before pointing a new binary at existing data.

## Development

The Rust workspace separates token rules in `keyspout-core`, storage in `keyspout-store` and commands in `ksp`. The local interface lives in `web/`.

```sh
cargo build --locked --release -p ksp
cargo test --workspace < /dev/null
```

## Security

A child can print or save a value. Expiry cannot recall a copy. Only run commands you trust. Follow the [security policy](SECURITY.md) to report vulnerabilities privately. Keep credentials and vault files out of reports.

## License

Keyspout uses the [MIT License](LICENSE).
