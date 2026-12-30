//! A share: a token only the named agent can open, signed by its issuer.
//!
//! The issuer signs the header (issuer identity, issuer verifying key,
//! recipient, secret name, expiry, uses) with an Ed25519 key derived from
//! the vault content key. The token carries the verifying key, so an agent
//! can check the signature without the owner's vault. The issuer then
//! generates an ephemeral X25519 pair, agrees a shared secret with the
//! recipient's public key, and seals the value under a key derived from that
//! secret, with the header JSON as associated data.

use crate::agent::{Agent, parse_public};
use crate::crypto::{self, CryptoError, Sealed};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

/// Problems sealing or opening a share token.
#[derive(Debug, Error)]
pub enum TokenError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("the token is not valid")]
    Invalid,
    #[error("the token signature is not valid")]
    Signature,
    #[error("the token has expired")]
    Expired,
    #[error("this agent cannot open the token: it is addressed to another key")]
    WrongAgent,
    #[error("the token has no uses left")]
    UsedUp,
}

/// The header a token carries, in the clear and bound as associated data.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenHeader {
    pub version: u32,
    /// Who shared the secret.
    pub issuer: String,
    /// The issuer's Ed25519 verifying key, base64. An agent checks the
    /// signature against this without the owner's vault.
    pub issuer_pub: String,
    /// The secret name, which is also the environment variable the child gets.
    pub name: String,
    /// Recipient X25519 public key, base64.
    pub recipient: String,
    /// Unix seconds after which the token refuses.
    pub expires_at: u64,
    /// How many runs the token allows.
    pub uses: u32,
    /// Vault binding for a Protected mode share; omitted in Personal mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
    /// Opaque issued share reference for a Protected mode token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_id: Option<String>,
    /// Stable recipient key id for a Protected mode token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_key_id: Option<String>,
}

/// A share in transferable form. Its JSON encoding is the token file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Token {
    pub header: TokenHeader,
    /// Ed25519 signature over the canonical header JSON, base64.
    pub signature: String,
    /// Ephemeral X25519 public key, base64.
    pub ephemeral: String,
    pub sealed: Sealed,
}

/// The issuer signing key for a vault content key.
///
/// It is derived from the content key, so it lives nowhere on disk; losing
/// the vault loses the key, and opening the vault restores it.
pub fn issuer_signing_key(vault_key: &[u8; 32]) -> SigningKey {
    let seed = crypto::sha256(&[b"keyspout issuer signing v1", vault_key]);
    SigningKey::from_bytes(&seed)
}

/// Derive the symmetric key for one ephemeral-recipient agreement.
fn shared_key(shared: &[u8; 32], ephemeral_pub: &[u8], recipient_pub: &[u8]) -> [u8; 32] {
    crypto::sha256(&[b"keyspout token v1", shared, ephemeral_pub, recipient_pub])
}

/// Seal a value to one agent's public key, signed by the vault's issuer key.
///
/// The plaintext is a JSON object `{"value": "<base64>"}` so any bytes
/// survive, secrets included.
pub fn seal_token(
    issuer: &str,
    name: &str,
    value: &[u8],
    recipient_pub: &PublicKey,
    expires_at: u64,
    uses: u32,
    vault_key: &[u8; 32],
) -> Result<Token, TokenError> {
    seal_token_fields(
        issuer,
        name,
        value,
        recipient_pub,
        expires_at,
        uses,
        vault_key,
        None,
        None,
        None,
    )
}

/// Seal a Protected mode token binding the vault, issued share id and key id
/// in the signed header.
#[allow(clippy::too_many_arguments)]
pub fn seal_token_protected(
    issuer: &str,
    name: &str,
    value: &[u8],
    recipient_pub: &PublicKey,
    recipient_key_id: &str,
    share_id: &str,
    vault_id: &str,
    expires_at: u64,
    uses: u32,
    vault_key: &[u8; 32],
) -> Result<Token, TokenError> {
    seal_token_fields(
        issuer,
        name,
        value,
        recipient_pub,
        expires_at,
        uses,
        vault_key,
        Some(vault_id.to_string()),
        Some(share_id.to_string()),
        Some(recipient_key_id.to_string()),
    )
}

#[allow(clippy::too_many_arguments)]
fn seal_token_fields(
    issuer: &str,
    name: &str,
    value: &[u8],
    recipient_pub: &PublicKey,
    expires_at: u64,
    uses: u32,
    vault_key: &[u8; 32],
    vault_id: Option<String>,
    share_id: Option<String>,
    recipient_key_id: Option<String>,
) -> Result<Token, TokenError> {
    if uses == 0 {
        return Err(TokenError::UsedUp);
    }
    let signing = issuer_signing_key(vault_key);
    let header = TokenHeader {
        version: 1,
        issuer: issuer.to_string(),
        issuer_pub: STANDARD.encode(signing.verifying_key().to_bytes()),
        name: name.to_string(),
        recipient: STANDARD.encode(recipient_pub.as_bytes()),
        expires_at,
        uses,
        vault_id,
        share_id,
        recipient_key_id,
    };
    let header_json = serde_json::to_vec(&header).map_err(|_| TokenError::Invalid)?;
    let signature = signing.sign(&header_json);
    let signature_b64 = STANDARD.encode(signature.to_bytes());

    let eph_secret = StaticSecret::random_from_rng(OsRng);
    let eph_pub = PublicKey::from(&eph_secret);
    let mut shared = eph_secret.diffie_hellman(recipient_pub).to_bytes();
    if shared == [0u8; 32] {
        return Err(TokenError::WrongAgent);
    }
    let mut key = shared_key(&shared, eph_pub.as_bytes(), recipient_pub.as_bytes());
    shared.zeroize();

    let plain = serde_json::to_vec(&serde_json::json!({
        "value": STANDARD.encode(value),
    }))
    .map_err(|_| TokenError::Invalid)?;
    let sealed = crypto::seal(&key, &header_json, &plain).map_err(|_| TokenError::Invalid)?;
    key.zeroize();

    Ok(Token {
        header,
        signature: signature_b64,
        ephemeral: STANDARD.encode(eph_pub.as_bytes()),
        sealed,
    })
}

/// Check the issuer's signature over the header. When a trusted issuer key is
/// supplied, the header's embedded key must equal it.
fn verify_header(
    token: &Token,
    header_json: &[u8],
    trusted_issuer: Option<&[u8; 32]>,
) -> Result<(), TokenError> {
    let pub_bytes = STANDARD
        .decode(&token.header.issuer_pub)
        .map_err(|_| TokenError::Signature)?;
    let pub_arr: [u8; 32] = pub_bytes.try_into().map_err(|_| TokenError::Signature)?;
    if let Some(expected) = trusted_issuer
        && expected != &pub_arr
    {
        return Err(TokenError::Signature);
    }
    let verifying = VerifyingKey::from_bytes(&pub_arr).map_err(|_| TokenError::Signature)?;
    let sig_bytes = STANDARD
        .decode(&token.signature)
        .map_err(|_| TokenError::Signature)?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| TokenError::Signature)?;
    let signature = Signature::from_bytes(&sig_arr);
    verifying
        .verify(header_json, &signature)
        .map_err(|_| TokenError::Signature)
}

/// Verify a token's own header signature without a recipient key or a
/// pinned issuer. This proves the header and signature agree with the
/// embedded issuer key; it says nothing about whether that issuer key is
/// the caller's vault. Personal token metadata read models use it so an
/// invalid token is reported instead of silently listed.
pub fn verify_token_header_self(token: &Token) -> Result<TokenHeader, TokenError> {
    if token.header.version != 1
        || token.header.name.is_empty()
        || token.header.name.len() > 128
        || token.header.uses == 0
    {
        return Err(TokenError::Invalid);
    }
    let header_json = serde_json::to_vec(&token.header).map_err(|_| TokenError::Invalid)?;
    verify_header(token, &header_json, None)?;
    Ok(token.header.clone())
}

/// Verify a token's header signature against the pinned Protected issuer
/// key without needing the recipient private key or opening the sealed
/// value. Refuses a foreign issuer or a changed header before a review is
/// created.
pub fn verify_token_header_trusted(
    token: &Token,
    trusted_issuer: &[u8; 32],
) -> Result<TokenHeader, TokenError> {
    if token.header.version != 1
        || token.header.name.is_empty()
        || token.header.name.len() > 128
        || token.header.uses == 0
    {
        return Err(TokenError::Invalid);
    }
    let header_json = serde_json::to_vec(&token.header).map_err(|_| TokenError::Invalid)?;
    verify_header(token, &header_json, Some(trusted_issuer))?;
    Ok(token.header.clone())
}

/// Open a token as one agent, checking the signature, recipient, expiry and
/// remaining uses.
///
/// `now` is unix seconds; the caller passes the clock so a test can choose it.
/// Returns the header and the value. The use count is the caller's to spend.
pub fn open_token(
    token: &Token,
    agent: &Agent,
    now: u64,
) -> Result<(TokenHeader, Vec<u8>), TokenError> {
    let header_json = serde_json::to_vec(&token.header).map_err(|_| TokenError::Invalid)?;
    verify_header(token, &header_json, None)?;
    open_verified(token, agent, now, &header_json)
}

/// Open a token after checking its header signature against a pinned issuer
/// verifying key from the protected store binding. A token must also carry
/// the expected vault and share binding when those are supplied.
#[allow(clippy::too_many_arguments)]
pub fn open_token_trusted(
    token: &Token,
    agent: &Agent,
    trusted_issuer: &[u8; 32],
    expected_vault_id: Option<&str>,
    expected_share_id: Option<&str>,
    expected_key_id: Option<&str>,
    now: u64,
) -> Result<(TokenHeader, Vec<u8>), TokenError> {
    if let Some(vault_id) = expected_vault_id
        && token.header.vault_id.as_deref() != Some(vault_id)
    {
        return Err(TokenError::Invalid);
    }
    if let Some(share_id) = expected_share_id
        && token.header.share_id.as_deref() != Some(share_id)
    {
        return Err(TokenError::Invalid);
    }
    if let Some(key_id) = expected_key_id
        && token.header.recipient_key_id.as_deref() != Some(key_id)
    {
        return Err(TokenError::WrongAgent);
    }
    let header_json = serde_json::to_vec(&token.header).map_err(|_| TokenError::Invalid)?;
    verify_header(token, &header_json, Some(trusted_issuer))?;
    open_verified(token, agent, now, &header_json)
}

fn open_verified(
    token: &Token,
    agent: &Agent,
    now: u64,
    header_json: &[u8],
) -> Result<(TokenHeader, Vec<u8>), TokenError> {
    let recipient = parse_public(&token.header.recipient).map_err(|_| TokenError::Invalid)?;
    if recipient.as_bytes() != agent.public.as_bytes() {
        return Err(TokenError::WrongAgent);
    }
    if now >= token.header.expires_at {
        return Err(TokenError::Expired);
    }
    let eph_bytes = STANDARD
        .decode(&token.ephemeral)
        .map_err(|_| TokenError::Invalid)?;
    let eph_arr: [u8; 32] = eph_bytes.try_into().map_err(|_| TokenError::Invalid)?;
    let eph_pub = PublicKey::from(eph_arr);
    let mut shared = agent.secret.diffie_hellman(&eph_pub).to_bytes();
    if shared == [0u8; 32] {
        return Err(TokenError::WrongAgent);
    }
    let mut key = shared_key(&shared, eph_pub.as_bytes(), agent.public.as_bytes());
    shared.zeroize();

    let plain =
        crypto::open(&key, header_json, &token.sealed).map_err(|_| TokenError::WrongAgent)?;
    key.zeroize();

    let doc: serde_json::Value = serde_json::from_slice(&plain).map_err(|_| TokenError::Invalid)?;
    let value_b64 = doc
        .get("value")
        .and_then(|v| v.as_str())
        .ok_or(TokenError::Invalid)?;
    let value = STANDARD
        .decode(value_b64)
        .map_err(|_| TokenError::Invalid)?;
    Ok((token.header.clone(), value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent;

    const VAULT_KEY: [u8; 32] = [9u8; 32];

    fn pair() -> (Token, Agent, Agent) {
        let (_, alice) = agent::create("alice", 1).unwrap();
        let (_, bob) = agent::create("bob", 1).unwrap();
        let token = seal_token(
            "owner",
            "DATABASE_URL",
            b"secret",
            &alice.public,
            100,
            2,
            &VAULT_KEY,
        )
        .unwrap();
        (token, alice, bob)
    }

    #[test]
    fn the_named_agent_opens_and_the_other_cannot() {
        let (token, alice, bob) = pair();
        let (header, value) = open_token(&token, &alice, 50).unwrap();
        assert_eq!(header.name, "DATABASE_URL");
        assert_eq!(value, b"secret");
        assert!(matches!(
            open_token(&token, &bob, 50),
            Err(TokenError::WrongAgent)
        ));
    }

    #[test]
    fn trusted_header_check_refuses_foreign_issuer_and_changed_header() {
        let (mut token, _alice, _bob) = pair();
        let trusted = issuer_signing_key(&VAULT_KEY).verifying_key().to_bytes();
        verify_token_header_trusted(&token, &trusted).unwrap();
        let foreign = issuer_signing_key(&[7u8; 32]).verifying_key().to_bytes();
        assert!(matches!(
            verify_token_header_trusted(&token, &foreign),
            Err(TokenError::Signature)
        ));
        token.header.name = "OTHER".into();
        assert!(matches!(
            verify_token_header_trusted(&token, &trusted),
            Err(TokenError::Signature)
        ));
    }

    #[test]
    fn an_expired_token_is_refused() {
        let (token, alice, _) = pair();
        assert!(matches!(
            open_token(&token, &alice, 100),
            Err(TokenError::Expired)
        ));
    }

    #[test]
    fn a_changed_header_breaks_the_signature() {
        let (mut token, alice, _) = pair();
        token.header.expires_at = 9999;
        assert!(matches!(
            open_token(&token, &alice, 50),
            Err(TokenError::Signature)
        ));
    }

    #[test]
    fn a_header_with_another_issuer_key_is_refused() {
        let (mut token, alice, _) = pair();
        let other = issuer_signing_key(&[1u8; 32]);
        token.header.issuer_pub = STANDARD.encode(other.verifying_key().to_bytes());
        assert!(matches!(
            open_token(&token, &alice, 50),
            Err(TokenError::Signature)
        ));
    }
}
