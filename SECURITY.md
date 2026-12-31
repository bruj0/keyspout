# Keyspout security policy

[Website](https://bruj0.net/keyspout/) · [Documentation](https://bruj0.net/keyspout/docs/) · [Homebrew](https://bruj0.net/keyspout/docs/#binary)

## Report a vulnerability

Email [ramakandra@gmail.com](mailto:ramakandra@gmail.com) privately. Include
the Keyspout version, OS version, mode, affected role, and steps to reproduce
the problem with test data. Explain what you expected and what happened.

Keep secrets, vault files, tokens, local UI links, and recovery keys out of
reports. Please give the maintainer time to investigate before you share
details in public.

## Verify the Keyspout 2.0.0 Mac installer

Keyspout Operator, Vault, the vault service and `ksp` share one universal image.
This build has local, ad hoc code signatures. Apple has neither signed the
installer with Developer ID nor notarized this build. A downloaded package
may trigger Gatekeeper. Respect managed-device policies. Never disable
Gatekeeper for this installation.

1. Download the [DMG](https://github.com/bruj0/keyspout/releases/download/v2.0.0/Keyspout-2.0.0-universal.dmg) and its [checksum](https://github.com/bruj0/keyspout/releases/download/v2.0.0/Keyspout-2.0.0-universal.dmg.sha256).
2. In Downloads, check the hash and confirm the source using an authenticated
   GitHub CLI. Compare the tag with the commit that you expect to install.

```sh
file=Keyspout-2.0.0-universal.dmg
shasum -a 256 -c "$file.sha256"
gh attestation verify "$file" --repo bruj0/keyspout \
  --signer-workflow bruj0/keyspout/.github/workflows/attest.yml \
  --source-ref refs/tags/v2.0.0 --source-digest 13c369885a9a5712533a895f71143434234dcdf0 \
  --deny-self-hosted-runners
```

3. If either check fails, stop. The Homebrew cask checks the download digest.
   Both routes use the same package and a separate local Terminal prompt.
   The administrator can change the installed software. The console login
   controls the shared display. Give agents no Accessibility, Input Monitoring
   or Screen Recording access.

## Verify the 2.0.0 CLI and Linux packages

The [v2.0.0 release](https://github.com/bruj0/keyspout/releases/tag/v2.0.0) includes six CLI archives, six CycloneDX
SBOMs, two DEBs, two RPMs and the universal Mac disk image. The
[release workflow](https://github.com/bruj0/keyspout/actions/runs/52959965957)
attested all 17 files at [the tagged commit](https://github.com/bruj0/keyspout/commit/13c369885a9a5712533a895f71143434234dcdf0).

Use an authenticated GitHub CLI in a new directory. This example downloads the
Apple Silicon CLI. For an Intel Mac, use `ksp-x86_64-apple-darwin.tar.xz`.
For Linux, copy the exact archive or package name from the release.

```sh
file=ksp-aarch64-apple-darwin.tar.xz
gh release download v2.0.0 --repo bruj0/keyspout --pattern "$file"
gh attestation verify "$file" --repo bruj0/keyspout \
  --signer-workflow bruj0/keyspout/.github/workflows/attest.yml \
  --source-ref refs/tags/v2.0.0 --source-digest 13c369885a9a5712533a895f71143434234dcdf0 \
  --deny-self-hosted-runners
```

Stop if the signature, workflow, tag or commit differs. The
[checksum list](https://github.com/bruj0/keyspout/releases/download/v2.0.0/sha256.sum)
covers the six CLI archives and the source archive. The DMG has its own checksum.
Keep v1 vaults separate from v2.

## Limits of secret sharing

Personal mode shares an OS account with the agent. Protected mode keeps
the vault in a second account. A command that receives an approved secret
can copy it. Revocation cannot erase copies. Rotate any exposed credential
at its provider.

## Archive: 2.0.0-beta.1

Use these commands only for the [original beta.1 CLI](https://github.com/bruj0/keyspout/releases/tag/v2.0.0-beta.1).
Those attestations refer to `main`. For stable builds, use the tag checks above.

The [build workflow](https://github.com/bruj0/keyspout/actions/runs/52749047313)
produced six native archives, six CycloneDX SBOMs and four Linux packages.
The workflow signed these files on main before the maintainer tagged the
exact source commit. GitHub records `refs/heads/main` in the provenance.

With the GitHub CLI installed and authenticated, run this example for
Apple Silicon. Substitute the corresponding filename for other targets.
Stop if the signature, workflow identity or source digest fails verification.

```sh
file=ksp-aarch64-apple-darwin.tar.xz
gh release download v2.0.0-beta.1 --repo bruj0/keyspout --pattern "$file"
gh attestation verify "$file" --repo bruj0/keyspout \
  --signer-workflow bruj0/keyspout/.github/workflows/attest.yml \
  --source-ref refs/heads/main --source-digest 9e7d65df9c56c4764ef1dd5643ca6d11b15790b1 \
  --deny-self-hosted-runners
```

The [beta.1 release page](https://github.com/bruj0/keyspout/releases/tag/v2.0.0-beta.1)
includes `SHA256SUMS` for the supplemental files. The formula, installer,
manifests and source archive have checksums only.
