# Keyspout security policy

## Report a vulnerability

Email [ramakandra@gmail.com](mailto:ramakandra@gmail.com) privately. Include
the Keyspout version, OS version, mode, affected role, and steps to reproduce
the problem with test data. Explain what you expected and what happened.

Keep secrets, vault files, tokens, local UI links, and recovery keys out of
reports. Please give the maintainer time to investigate before you share
details in public.

## Versions under review

The maintainer is testing 2.0.0-beta.1 in private. Please report v1 issues
with the exact v1 version. Use a fresh account for the beta and keep your
v1 vault separate.

## Check the private beta

Get the review key fingerprint from the maintainer through a separate
channel. Compare it with the first command's output before you continue.

```sh
openssl dgst -sha256 review-public.pem
openssl dgst -sha256 -verify review-public.pem -signature review.sig review.intoto.json
```

Expect `Verified OK`. Compare the SHA-256 digest of your file with its entry
in the signed statement. Stop if the file is absent or the digest differs.
The signature records a local review. GitHub has not attested this beta.
The macOS binaries lack Developer ID signatures and notarization.

## Limits of secret sharing

Personal mode shares an OS account with the agent. Protected mode keeps
the vault in a second account. A command that receives an approved secret
can copy it. Revocation cannot erase copies. Rotate any exposed credential
at its provider.
