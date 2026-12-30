---
context_name: "Keyspout core"
version: "1"
created: "2026-12-18T00:00:00+00:00"
updated: "2026-12-18T00:00:00+00:00"
---

# Keyspout core

Crate-local vocabulary for the pure value layer: vault cryptography, records,
tokens, Protected mode binding and signed share contracts. Cross-crate
product terms live in the root [CONTEXT.md](../../CONTEXT.md).

## Language

**Vault Envelope**:
The serialized vault id, Argon2id salt and wrapped content key stored in `vault.json` before a password unwraps the content key.
_Avoid_: vault file, encrypted vault
_Subsystems_: keyspout-core
_Files_: crates/keyspout-core/src/vault.rs
_Relates to_: Vault, Binding
_History_:
- 2026-12-18 (crate-context): Term introduced for the pure core crate.

**Issuer Signing Key**:
The Ed25519 key derived from the vault content key with a domain-separated hash to authenticate token headers and never written to disk.
_Avoid_: issuer keypair, vault signing key
_Subsystems_: keyspout-core
_Files_: crates/keyspout-core/src/token.rs
_Relates to_: Token, Vault
_History_:
- 2026-12-18 (crate-context): Term introduced for the pure core crate.

**Recipient Seal**:
The X25519 recipient-encrypted token payload whose AEAD key is derived from the recipient public key and a fresh ephemeral key.
_Avoid_: token envelope, sealed token
_Subsystems_: keyspout-core
_Files_: crates/keyspout-core/src/token.rs, crates/keyspout-core/src/crypto.rs
_Relates to_: Token, Agent
_History_:
- 2026-12-18 (crate-context): Term introduced for the pure core crate.

**Share Request Contract**:
The versioned canonical `ShareRequest`, `SignedShareRequest` and `ShareEnrollment` values with the request digest and agent Ed25519 verification rules. The enrollment review digest binds both validated public keys and the creation time to the review.
_Avoid_: request envelope, share ticket
_Subsystems_: keyspout-core
_Files_: crates/keyspout-core/src/share.rs
_Relates to_: Share Request, Agent Enrollment, Agent
_History_:
- 2026-12-19 (protected-sharing): Term introduced for the pure core crate.

**Share Decision Contract**:
The versioned canonical `ShareDecision` and `SignedShareDecision` with domain-separated issuer signatures and the exact Record, recipient, expiry and use bindings.
_Avoid_: approval token, response contract
_Subsystems_: keyspout-core
_Files_: crates/keyspout-core/src/share.rs
_Relates to_: Share Decision, CLI Share Review, Token
_History_:
- 2026-12-19 (protected-sharing): Term introduced for the pure core crate.

**Request-Signing Key**:
The agent's Ed25519 key pair kept in `request.key` and used only to sign Share Requests; it is distinct from the X25519 recipient key.
_Avoid_: agent signing key, request key card
_Subsystems_: keyspout-core
_Files_: crates/keyspout-core/src/agent.rs, crates/keyspout-core/src/share.rs
_Relates to_: Agent, Share Request, Request-Signing Key File
_History_:
- 2026-12-19 (protected-sharing): Term introduced for the pure core crate.

**Request-Signing Key File**:
The 0600 JSON shape `RequestSigningKeyFile` holding the Ed25519 seed and public key for one agent and zeroizing the seed on drop.
_Avoid_: key store, seed file
_Subsystems_: keyspout-core
_Files_: crates/keyspout-core/src/agent.rs
_Relates to_: Request-Signing Key, Agent
_History_:
- 2026-12-19 (protected-sharing): Term introduced for the pure core crate.

## Relationships

- The **Vault Envelope** unwraps to the **Vault**, whose content key derives the **Issuer Signing Key** used by every **Token**.
- A **Recipient Seal** binds a **Token** value to one **Agent** public key.
- A **Share Request Contract** verifies the agent's **Request-Signing Key** over the canonical request; a **Share Decision Contract** verifies the vault-derived **Issuer Signing Key** over the approved, denied or expired outcome.
- An **Agent Enrollment** binds the **Agent** public keys used by a **Share Request** and its recipient seal.

## Flagged Ambiguities

- "binding" in this crate can mean record associated data or Protected installation data. Resolved at the root vocabulary: record data is **Binding**; installation state is **Installation Binding**.
