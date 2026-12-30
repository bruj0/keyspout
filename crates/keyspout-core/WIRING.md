# WIRING: keyspout-core

## User Experience

This is the pure value layer of Keyspout. It renders no user interface of
its own; its caller sees typed results and one-sentence refusals.

- `Vault::create(password)` creates a vault id, salt and wrapped content key;
  `Vault::open(&VaultFile, password)` returns the unlocked `Vault` or
  `VaultError::WrongPassword`.
- `record::seal_record` and `record::open_record` seal and open one secret
  version under a `Bound` identity.
- `names::seal_names` and `names::open_names` seal and open the name-to-id
  map under the vault content key and vault id; `names::encode_plain_names`
  and `decode_plain_names` validate the Protected plaintext index shape.
- `agent::create`, `AgentKeyFile::open` and `parse_public` manage an X25519
  agent key pair; `RequestSigningKeyFile` manages the separate Ed25519
  request-signing pair. `share::{ShareRequest, SignedShareRequest,
  ShareDecision, SignedShareDecision, CliShareReview, AgentEnrollment}` are
  the canonical, versioned CLI-sharing contracts with domain-separated
  signatures over the request and decision payloads.
- `token::seal_token` and `token::open_token` issue and verify
  a recipient-sealed, issuer-signed share token. `seal_token_protected`,
  `verify_token_header_trusted` and `open_token_trusted` bind a token to the
  vault id, unique share id and recipient key id under a pinned issuer key.
- `protected::{Mode, ProtectedBinding}` are the pure Protected mode values:
  the account mode and the installation binding that pins the vault id,
  Keyspout UID, Operator UID and discovery marker.
- No function here prints a secret value, reads a file, opens a network
  connection, calls a clock or knows about argv.

## Data Flow

- **Vault:** `password` -> Argon2id KEK -> unwraps the 32-byte content key
  sealed with associated data equal to the vault id.
- **Record:** `Bound { vault_id, scope, name, version }` -> length-prefixed
  associated data; `vault_key` + value -> `RecordFile`; open checks the
  binding and AEAD tag before returning bytes.
- **Name index:** `vault_key` + vault id + `BTreeMap<String, String>` ->
  `Sealed`; open returns the map or `NamesError::Open`. Protected mode
  encodes the same name-to-id map with `encode_plain_names`; its ACL is the
  store's responsibility, not this crate's.
- **Agent:** X25519 secret/public pair -> `AgentKeyFile` (base64 JSON) or
  `Agent`; `parse_public` rejects zero/low-order public keys.
- **Token:** issuer-derived Ed25519 signing key signs the header JSON;
  recipient X25519 public key + ephemeral X25519 key derive the AEAD key;
  `Token` carries header, signature, ephemeral public key and sealed value.
  `open_token` verifies the signature, recipient, expiry and ciphertext, then
  returns the header and value. The caller owns the use counter.
- **Protected binding:** `ProtectedBinding` carries the vault id, trusted
  issuer key, account identities and discovery marker; mode and binding
  parsing reject malformed or unknown versions.
- **CLI sharing contracts:** a `ShareRequest` canonical digest covers the
  request id, nonce, secret name, recipient and request-signing keys,
  fingerprints, expiry and uses; the agent Ed25519 signature verifies it.
  `AgentEnrollment::review_digest` checks the public fields and hashes their
  canonical JSON with an enrollment-specific prefix. It binds the browser's
  fingerprint check to the record the CLI stores.
  A `ShareDecision` canonical digest covers the reviewed request digest,
  Review id/digest, exact Record id/version/digest, recipient, share id,
  expiry, uses and outcome; the vault-derived issuer signature uses
  `keyspout protected share decision v1:` and the token header keeps its own
  domain.

## State Ownership

The crate owns only in-memory values. `Vault` owns the content key and
zeroizes it on drop; `Agent` owns the X25519 secret and zeroizes it through
its secret type; `RequestSigningKeyFile` zeroizes its Ed25519 seed on drop.
`AgentKeyFile`, `RequestSigningKeyFile`, `Token`, `TokenHeader`, `RecordFile`,
`Sealed` and `ProtectedBinding` are serializable data shapes. There is no
global state, cache or filesystem ownership here; the caller decides when
values are written and when counters are spent.

## Host Dependencies

None. This crate has no filesystem, process, terminal, HTTP or environment
dependency. Cryptography uses the Rust crates in `Cargo.toml`; randomness
comes from the OS source through `crypto::random_bytes`.

## CDP Hooks

None. This crate renders no DOM and exposes no selectors.

## Verification

| Claim | Check |
|---|---|
| Vault opens with its own password and refuses another | `cargo test -p keyspout-core` (`vault` tests) |
| Agent keys round-trip and invalid names/public keys are refused | `cargo test -p keyspout-core` (`agent` tests) |
| Records and name indexes refuse another key or binding | `cargo test -p keyspout-core` (`record`, `names` tests) |
| Tokens refuse another recipient, expiry and changed headers | `cargo test -p keyspout-core` (`token` tests) |
| Protected mode and binding parsing refuse malformed or mismatched values | `cargo test -p keyspout-core` (`protected` tests) |
| A token header is refused unless its issuer matches the pinned Protected issuer key | `cargo test -p keyspout-core` (`token::tests::trusted_header_check_refuses_foreign_issuer_and_changed_header`) |
| Share Requests bind their keys and fields, and Share Decisions use the issuer domain and refuse changes | `cargo test -p keyspout-core` (`share` tests) |
| Protected plaintext names round-trip and refuse malformed shapes | `cargo test -p keyspout-core` (`names` tests) |
