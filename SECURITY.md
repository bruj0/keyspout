# Keyspout security policy

[Website](https://bruj0.net/keyspout/) · [Documentation](https://bruj0.net/keyspout/docs/) · [Homebrew](https://bruj0.net/keyspout/docs/#binary)

## Report a vulnerability

Email [ramakandra@gmail.com](mailto:ramakandra@gmail.com) privately. Include
the Keyspout version, OS version, mode, affected role, and steps to reproduce
the problem with test data. Explain what you expected and what happened.

Keep secrets, vault files, tokens, local UI links, and recovery keys out of
reports. Please give the maintainer time to investigate before you share
details in public.

## Beta testing

[2.0.0-beta.1](https://github.com/bruj0/keyspout/releases/tag/v2.0.0-beta.1)
is a public prerelease. Use a fresh macOS account and keep v1 data separate.
Report the exact version from `ksp --version`. The macOS builds lack Apple
Developer ID signatures and notarization.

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
