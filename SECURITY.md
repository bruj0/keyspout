# Keyspout security policy

[Website](https://bruj0.net/keyspout/) · [Documentation](https://bruj0.net/keyspout/docs/) · [Homebrew](https://bruj0.net/keyspout/docs/#binary)

## Report a vulnerability

Email [ramakandra@gmail.com](mailto:ramakandra@gmail.com) privately. Include
the Keyspout version, OS version, mode, affected role, and steps to reproduce
the problem with test data. Explain what you expected and what happened.

Keep secrets, vault files, tokens, local UI links, and recovery keys out of
reports. Please give the maintainer time to investigate before you share
details in public.

## Review the Mac beta

Keyspout Operator, Vault, the vault service and `ksp` share one universal image.
This preview has local, ad hoc code signatures. Apple has neither signed the
installer with Developer ID nor notarized this build. A downloaded package
may trigger Gatekeeper. Respect managed-device policies. Never disable
Gatekeeper for this installation.

1. Download the [DMG](https://github.com/bruj0/keyspout/releases/download/v2.0.0-beta.2/Keyspout-2.0.0-beta.2-universal.dmg) and its [checksum](https://github.com/bruj0/keyspout/releases/download/v2.0.0-beta.2/Keyspout-2.0.0-beta.2-universal.dmg.sha256).
2. In Downloads, check the hash and confirm the source using an authenticated
   GitHub CLI. Compare the tag with the commit that you expect to install.

```sh
file=Keyspout-2.0.0-beta.2-universal.dmg
shasum -a 256 -c "$file.sha256"
gh attestation verify "$file" --repo bruj0/keyspout \
  --signer-workflow bruj0/keyspout/.github/workflows/attest.yml \
  --source-ref refs/tags/v2.0.0-beta.2 --deny-self-hosted-runners
```

3. If either check fails, stop. The Homebrew cask checks the download digest.
   Both routes use the same package and a separate local Terminal prompt.
   The administrator can change the installed software. The console login
   controls the shared display. Give agents no Accessibility, Input Monitoring
   or Screen Recording access.

### Earlier release

The original [2.0.0-beta.1](https://github.com/bruj0/keyspout/releases/tag/v2.0.0-beta.1)
CLI build used the main ref. Use the exact main commit in the example below
only for those beta.1 files. Keep v1 vaults separate.

## Limits of secret sharing

Personal mode shares an OS account with the agent. Protected mode keeps
the vault in a second account. A command that receives an approved secret
can copy it. Revocation cannot erase copies. Rotate any exposed credential
at its provider.

## Verify 2.0.0-beta.1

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

The [release page](https://github.com/bruj0/keyspout/releases/tag/v2.0.0-beta.1)
includes `SHA256SUMS` for the supplemental files. The formula, installer,
manifests and source archive have checksums only.
