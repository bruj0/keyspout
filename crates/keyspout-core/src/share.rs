//! Versioned contracts for agent-initiated Protected sharing: a signed Share
//! Request, an issuer-signed Decision, an exact Record binding and agent
//! public-key enrollment.
//!
//! Every value here is pure data and canonical JSON. No contract carries a
//! vault password, a vault content key, an agent private key or a plaintext
//! secret value.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::agent;
use crate::crypto;
use crate::record::RecordFile;
use crate::token::Token;

/// Domain separator for an agent-signed Share Request and its digest.
pub const SHARE_REQUEST_PREFIX: &[u8] = b"keyspout share request v1:";
/// Domain separator for a share decision signature.
pub const SHARE_DECISION_PREFIX: &[u8] = b"keyspout protected share decision v1:";
/// Domain separator for a CLI share review digest.
pub const SHARE_REVIEW_PREFIX: &[u8] = b"keyspout protected share review v1:";
/// Domain separator for the digest of a canonical sealed Record.
pub const SEALED_RECORD_PREFIX: &[u8] = b"keyspout sealed record v1:";
/// Domain separator for the digest of a canonical recipient-sealed token.
pub const SHARE_TOKEN_PREFIX: &[u8] = b"keyspout protected share token v1:";

/// Problems validating or authenticating a sharing contract.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ShareError {
    #[error("the sharing contract is not valid")]
    Invalid,
    #[error("the sharing contract version {0} is not supported")]
    UnsupportedVersion(u32),
    #[error("the sharing signature is not valid")]
    Signature,
    #[error("the sharing contract is bound to another key")]
    WrongKey,
    #[error("the sharing contract has expired")]
    Expired,
    #[error("the sharing contract does not match the reviewed request")]
    BindingMismatch,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn is_hex_exact(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_secret_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

fn valid_agent_name(name: &str) -> bool {
    agent::valid_name(name)
}

fn decode_public(b64: &str) -> Result<[u8; 32], ShareError> {
    let bytes = STANDARD.decode(b64).map_err(|_| ShareError::Invalid)?;
    bytes.try_into().map_err(|_| ShareError::Invalid)
}

fn decode_signature(b64: &str) -> Result<Signature, ShareError> {
    let bytes = STANDARD.decode(b64).map_err(|_| ShareError::Signature)?;
    let arr: [u8; 64] = bytes.try_into().map_err(|_| ShareError::Signature)?;
    Ok(Signature::from_bytes(&arr))
}

fn signed_bytes(prefix: &[u8], canonical: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(prefix.len() + canonical.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(canonical);
    out
}

fn digest_with(prefix: &[u8], canonical: &[u8]) -> String {
    hex(&crypto::sha256(&[prefix, canonical]))
}

/// Stable key id for an Ed25519 request-signing public key, base64.
pub fn request_key_id(public_b64: &str) -> Result<String, ShareError> {
    let bytes = STANDARD
        .decode(public_b64)
        .map_err(|_| ShareError::Invalid)?;
    if bytes.len() != 32 {
        return Err(ShareError::Invalid);
    }
    let digest = crypto::sha256(&[b"keyspout request key id v1:", &bytes]);
    Ok(digest[..8].iter().map(|b| format!("{b:02x}")).collect())
}

/// Full fingerprint for an Ed25519 request-signing public key, base64.
pub fn request_fingerprint(public_b64: &str) -> Result<String, ShareError> {
    let bytes = STANDARD
        .decode(public_b64)
        .map_err(|_| ShareError::Invalid)?;
    if bytes.len() != 32 {
        return Err(ShareError::Invalid);
    }
    let digest = crypto::sha256(&[b"keyspout request key fingerprint v1:", &bytes]);
    Ok(hex(&digest))
}

/// Validate an Ed25519 verifying key encoded base64 and return its raw bytes.
pub fn parse_request_public(b64: &str) -> Result<[u8; 32], ShareError> {
    let bytes = decode_public(b64)?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| ShareError::Invalid)?;
    Ok(bytes)
}

/// An agent's request to share one named secret with itself.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShareRequest {
    pub version: u32,
    pub request_id: String,
    pub nonce: String,
    pub created_at: u64,
    /// Requested expiry of the resulting share, unix seconds.
    pub expires_at: u64,
    pub uses: u32,
    pub secret_name: String,
    pub agent_name: String,
    /// The X25519 public key that opens the issued token, base64.
    pub recipient_public: String,
    pub recipient_key_id: String,
    pub recipient_fingerprint: String,
    /// The separate Ed25519 public key that signs requests, base64.
    pub request_public: String,
    pub request_key_id: String,
    pub request_fingerprint: String,
}

impl ShareRequest {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        request_id: String,
        nonce: String,
        created_at: u64,
        expires_at: u64,
        uses: u32,
        secret_name: &str,
        agent_name: &str,
        recipient_public: &str,
        request_public: &str,
    ) -> Result<Self, ShareError> {
        let request = Self {
            version: 1,
            request_id,
            nonce,
            created_at,
            expires_at,
            uses,
            secret_name: secret_name.to_string(),
            agent_name: agent_name.to_string(),
            recipient_public: recipient_public.to_string(),
            recipient_key_id: agent::key_id(recipient_public).map_err(|_| ShareError::Invalid)?,
            recipient_fingerprint: agent::fingerprint(recipient_public)
                .map_err(|_| ShareError::Invalid)?,
            request_public: request_public.to_string(),
            request_key_id: request_key_id(request_public)?,
            request_fingerprint: request_fingerprint(request_public)?,
        };
        request.validate()?;
        Ok(request)
    }

    pub fn validate(&self) -> Result<(), ShareError> {
        if self.version != 1 {
            return Err(ShareError::UnsupportedVersion(self.version));
        }
        if !is_hex_exact(&self.request_id, 32)
            || !is_hex_exact(&self.nonce, 32)
            || self.expires_at <= self.created_at
            || self.uses == 0
            || !valid_secret_name(&self.secret_name)
            || !valid_agent_name(&self.agent_name)
            || !is_hex_exact(&self.recipient_key_id, 16)
            || !is_hex_exact(&self.recipient_fingerprint, 64)
            || !is_hex_exact(&self.request_key_id, 16)
            || !is_hex_exact(&self.request_fingerprint, 64)
            || decode_public(&self.recipient_public).is_err()
            || parse_request_public(&self.request_public).is_err()
            || agent::key_id(&self.recipient_public).ok().as_deref()
                != Some(self.recipient_key_id.as_str())
            || agent::fingerprint(&self.recipient_public).ok().as_deref()
                != Some(self.recipient_fingerprint.as_str())
            || request_key_id(&self.request_public).ok().as_deref()
                != Some(self.request_key_id.as_str())
            || request_fingerprint(&self.request_public).ok().as_deref()
                != Some(self.request_fingerprint.as_str())
        {
            return Err(ShareError::Invalid);
        }
        Ok(())
    }

    pub fn canonical(&self) -> Result<Vec<u8>, ShareError> {
        serde_json::to_vec(self).map_err(|_| ShareError::Invalid)
    }

    pub fn digest(&self) -> Result<String, ShareError> {
        let canonical = self.canonical()?;
        Ok(digest_with(SHARE_REQUEST_PREFIX, &canonical))
    }

    pub fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }
}

/// A Share Request and its agent Ed25519 signature.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedShareRequest {
    pub request: ShareRequest,
    pub signature: String,
}

impl SignedShareRequest {
    pub fn sign(request: ShareRequest, signing: &SigningKey) -> Result<Self, ShareError> {
        request.validate()?;
        let canonical = request.canonical()?;
        let bytes = signed_bytes(SHARE_REQUEST_PREFIX, &canonical);
        Ok(Self {
            signature: STANDARD.encode(signing.sign(&bytes).to_bytes()),
            request,
        })
    }

    /// Sign a Share Request with an agent's saved Ed25519 key file.
    pub fn sign_with_key_file(
        request: ShareRequest,
        key: &agent::RequestSigningKeyFile,
    ) -> Result<Self, ShareError> {
        let signing = key.open().map_err(|_| ShareError::WrongKey)?;
        if request.request_public != key.public {
            return Err(ShareError::WrongKey);
        }
        Self::sign(request, &signing)
    }

    /// Verify shape, signature and the embedded signing key identity.
    pub fn verify(&self) -> Result<(), ShareError> {
        self.request.validate()?;
        let public = parse_request_public(&self.request.request_public)?;
        let verifying = VerifyingKey::from_bytes(&public).map_err(|_| ShareError::Signature)?;
        let signature = decode_signature(&self.signature)?;
        let canonical = self.request.canonical()?;
        let bytes = signed_bytes(SHARE_REQUEST_PREFIX, &canonical);
        verifying
            .verify(&bytes, &signature)
            .map_err(|_| ShareError::Signature)
    }

    pub fn digest(&self) -> Result<String, ShareError> {
        self.request.digest()
    }

    pub fn encode(&self) -> Result<String, ShareError> {
        self.verify()?;
        let value = serde_json::to_string(self).map_err(|_| ShareError::Invalid)?;
        Ok(value)
    }

    pub fn decode(text: &str) -> Result<Self, ShareError> {
        if text.is_empty() || text.len() > 64 * 1024 {
            return Err(ShareError::Invalid);
        }
        let signed: Self = serde_json::from_str(text).map_err(|_| ShareError::Invalid)?;
        signed.verify()?;
        Ok(signed)
    }
}

/// What happened to a request.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DecisionOutcome {
    Approved,
    Denied,
    Expired,
}

/// The issuer-signed outcome of reviewing one Share Request. It pins the exact
/// Record, recipient and limits that were reviewed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShareDecision {
    pub version: u32,
    pub review_id: String,
    pub request_id: String,
    pub request_digest: String,
    pub review_digest: String,
    pub secret_name: String,
    pub agent_name: String,
    pub record_id: String,
    pub record_version: u32,
    pub record_digest: String,
    pub share_id: String,
    pub recipient_key_id: String,
    pub recipient_fingerprint: String,
    pub outcome: DecisionOutcome,
    pub decided_at: u64,
    pub share_expires_at: u64,
    pub uses: u32,
    pub sweep_interval_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_digest: Option<String>,
}

impl ShareDecision {
    pub fn validate(&self) -> Result<(), ShareError> {
        if self.version != 1 {
            return Err(ShareError::UnsupportedVersion(self.version));
        }
        if !is_hex_exact(&self.review_id, 32)
            || !is_hex_exact(&self.request_id, 32)
            || !is_hex_exact(&self.request_digest, 64)
            || !is_hex_exact(&self.review_digest, 64)
            || !is_hex_exact(&self.record_id, 32)
            || !is_hex_exact(&self.record_digest, 64)
            || !is_hex_exact(&self.share_id, 32)
            || !is_hex_exact(&self.recipient_key_id, 16)
            || !is_hex_exact(&self.recipient_fingerprint, 64)
            || self.record_version == 0
            || self.share_expires_at == 0
            || self.uses == 0
            || self.sweep_interval_secs == 0
            || !valid_secret_name(&self.secret_name)
            || !valid_agent_name(&self.agent_name)
        {
            return Err(ShareError::Invalid);
        }
        match self.outcome {
            DecisionOutcome::Approved => {
                if self.token_file.as_deref() != Some("token.ksp") {
                    return Err(ShareError::Invalid);
                }
                if !self
                    .token_digest
                    .as_deref()
                    .is_some_and(|d| is_hex_exact(d, 64))
                {
                    return Err(ShareError::Invalid);
                }
            }
            DecisionOutcome::Denied | DecisionOutcome::Expired => {
                if self.token_file.is_some() || self.token_digest.is_some() {
                    return Err(ShareError::Invalid);
                }
            }
        }
        Ok(())
    }

    pub fn canonical(&self) -> Result<Vec<u8>, ShareError> {
        serde_json::to_vec(self).map_err(|_| ShareError::Invalid)
    }

    pub fn digest(&self) -> Result<String, ShareError> {
        let canonical = self.canonical()?;
        Ok(digest_with(SHARE_DECISION_PREFIX, &canonical))
    }
}

/// A Share Decision signed by the vault-derived issuer key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedShareDecision {
    pub decision: ShareDecision,
    pub signature: String,
}

impl SignedShareDecision {
    pub fn sign(decision: ShareDecision, issuer: &SigningKey) -> Result<Self, ShareError> {
        decision.validate()?;
        let canonical = decision.canonical()?;
        let bytes = signed_bytes(SHARE_DECISION_PREFIX, &canonical);
        Ok(Self {
            signature: STANDARD.encode(issuer.sign(&bytes).to_bytes()),
            decision,
        })
    }

    pub fn verify(&self, trusted_issuer: &[u8; 32]) -> Result<(), ShareError> {
        self.decision.validate()?;
        let verifying =
            VerifyingKey::from_bytes(trusted_issuer).map_err(|_| ShareError::Signature)?;
        let signature = decode_signature(&self.signature)?;
        let canonical = self.decision.canonical()?;
        let bytes = signed_bytes(SHARE_DECISION_PREFIX, &canonical);
        verifying
            .verify(&bytes, &signature)
            .map_err(|_| ShareError::Signature)
    }

    pub fn encode(&self) -> Result<String, ShareError> {
        serde_json::to_string(self).map_err(|_| ShareError::Invalid)
    }

    pub fn decode(text: &str, trusted_issuer: &[u8; 32]) -> Result<Self, ShareError> {
        if text.is_empty() || text.len() > 64 * 1024 {
            return Err(ShareError::Invalid);
        }
        let signed: Self = serde_json::from_str(text).map_err(|_| ShareError::Invalid)?;
        signed.verify(trusted_issuer)?;
        Ok(signed)
    }
}

/// A pending CLI-only share review. It pins the exact Record version and
/// recipient that the operator reviewed; the unchanged UI never reads this.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CliShareReview {
    pub version: u32,
    pub review_id: String,
    pub request_id: String,
    pub request_digest: String,
    pub request_nonce: String,
    pub secret_name: String,
    pub agent_name: String,
    pub recipient_public: String,
    pub recipient_key_id: String,
    pub recipient_fingerprint: String,
    pub request_public: String,
    pub request_key_id: String,
    pub request_fingerprint: String,
    pub record_id: String,
    pub record_version: u32,
    pub record_digest: String,
    pub share_id: String,
    pub share_expires_at: u64,
    pub uses: u32,
    pub sweep_interval_secs: u64,
    pub created_at: u64,
    pub expires_at: u64,
}

impl CliShareReview {
    pub fn validate(&self) -> Result<(), ShareError> {
        if self.version != 1 {
            return Err(ShareError::UnsupportedVersion(self.version));
        }
        if !is_hex_exact(&self.review_id, 32)
            || !is_hex_exact(&self.request_id, 32)
            || !is_hex_exact(&self.request_digest, 64)
            || !is_hex_exact(&self.request_nonce, 32)
            || !is_hex_exact(&self.recipient_key_id, 16)
            || !is_hex_exact(&self.recipient_fingerprint, 64)
            || !is_hex_exact(&self.request_key_id, 16)
            || !is_hex_exact(&self.request_fingerprint, 64)
            || !is_hex_exact(&self.record_id, 32)
            || !is_hex_exact(&self.record_digest, 64)
            || !is_hex_exact(&self.share_id, 32)
            || self.record_version == 0
            || self.share_expires_at <= self.created_at
            || self.uses == 0
            || self.sweep_interval_secs == 0
            || self.expires_at <= self.created_at
            || !valid_secret_name(&self.secret_name)
            || !valid_agent_name(&self.agent_name)
        {
            return Err(ShareError::Invalid);
        }
        Ok(())
    }

    pub fn canonical(&self) -> Result<Vec<u8>, ShareError> {
        serde_json::to_vec(self).map_err(|_| ShareError::Invalid)
    }

    pub fn digest(&self) -> Result<String, ShareError> {
        let canonical = self.canonical()?;
        Ok(digest_with(SHARE_REVIEW_PREFIX, &canonical))
    }

    pub fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }
}

/// A public-only agent enrollment. The private keys stay in the Operator home.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentEnrollment {
    pub version: u32,
    pub name: String,
    pub created_at: u64,
    pub recipient_public: String,
    pub recipient_key_id: String,
    pub recipient_fingerprint: String,
    pub request_public: String,
    pub request_key_id: String,
    pub request_fingerprint: String,
}

impl AgentEnrollment {
    /// Bind an enrollment review to all validated public fields, including both keys.
    pub fn review_digest(&self) -> Result<String, ShareError> {
        self.validate()?;
        let canonical = serde_json::to_vec(self).map_err(|_| ShareError::Invalid)?;
        Ok(digest_with(
            b"keyspout protected enrollment review v1:",
            &canonical,
        ))
    }

    pub fn from_publics(
        name: &str,
        recipient_public: &str,
        request_public: &str,
        created_at: u64,
    ) -> Result<Self, ShareError> {
        let enrollment = Self {
            version: 1,
            name: name.to_string(),
            created_at,
            recipient_public: recipient_public.to_string(),
            recipient_key_id: agent::key_id(recipient_public).map_err(|_| ShareError::Invalid)?,
            recipient_fingerprint: agent::fingerprint(recipient_public)
                .map_err(|_| ShareError::Invalid)?,
            request_public: request_public.to_string(),
            request_key_id: request_key_id(request_public)?,
            request_fingerprint: request_fingerprint(request_public)?,
        };
        enrollment.validate()?;
        Ok(enrollment)
    }

    pub fn validate(&self) -> Result<(), ShareError> {
        if self.version != 1 {
            return Err(ShareError::UnsupportedVersion(self.version));
        }
        if !valid_agent_name(&self.name)
            || !is_hex_exact(&self.recipient_key_id, 16)
            || !is_hex_exact(&self.recipient_fingerprint, 64)
            || !is_hex_exact(&self.request_key_id, 16)
            || !is_hex_exact(&self.request_fingerprint, 64)
            || decode_public(&self.recipient_public).is_err()
            || parse_request_public(&self.request_public).is_err()
            || agent::key_id(&self.recipient_public).ok().as_deref()
                != Some(self.recipient_key_id.as_str())
            || agent::fingerprint(&self.recipient_public).ok().as_deref()
                != Some(self.recipient_fingerprint.as_str())
            || request_key_id(&self.request_public).ok().as_deref()
                != Some(self.request_key_id.as_str())
            || request_fingerprint(&self.request_public).ok().as_deref()
                != Some(self.request_fingerprint.as_str())
        {
            return Err(ShareError::Invalid);
        }
        Ok(())
    }
}

/// Domain-separated digest of the canonical sealed Record bytes.
pub fn record_digest(record: &RecordFile) -> Result<String, ShareError> {
    let canonical = serde_json::to_vec(record).map_err(|_| ShareError::Invalid)?;
    Ok(digest_with(SEALED_RECORD_PREFIX, &canonical))
}

/// Domain-separated digest of the canonical token JSON.
pub fn token_digest(token: &Token) -> Result<String, ShareError> {
    let canonical = serde_json::to_vec(token).map_err(|_| ShareError::Invalid)?;
    Ok(digest_with(SHARE_TOKEN_PREFIX, &canonical))
}

/// Digest of an agent's exact Share Request bytes as stored on disk.
pub fn request_file_digest(signed: &SignedShareRequest) -> Result<String, ShareError> {
    signed.digest()
}

/// Validate the fields of a request against the enrolled public keys it names.
pub fn enrollment_matches_request(
    enrollment: &AgentEnrollment,
    request: &ShareRequest,
) -> Result<(), ShareError> {
    enrollment.validate()?;
    request.validate()?;
    if enrollment.name != request.agent_name
        || enrollment.recipient_public != request.recipient_public
        || enrollment.recipient_key_id != request.recipient_key_id
        || enrollment.recipient_fingerprint != request.recipient_fingerprint
        || enrollment.request_public != request.request_public
        || enrollment.request_key_id != request.request_key_id
        || enrollment.request_fingerprint != request.request_fingerprint
    {
        return Err(ShareError::WrongKey);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signing() -> SigningKey {
        let seed: [u8; 32] = crypto::random_bytes(32).unwrap().try_into().unwrap();
        SigningKey::from_bytes(&seed)
    }

    fn agent_publics() -> (String, String) {
        let (file, _) = agent::create("build", 1).unwrap();
        let key = signing();
        (file.public, STANDARD.encode(key.verifying_key().to_bytes()))
    }

    fn request_for() -> (SignedShareRequest, SigningKey) {
        let (recipient, request_pub) = agent_publics();
        let key = signing();
        let _ = request_pub;
        let request = ShareRequest::new(
            "0123456789abcdef0123456789abcdef".into(),
            "fedcba9876543210fedcba9876543210".into(),
            100,
            200,
            2,
            "DATABASE_URL",
            "build",
            &recipient,
            &STANDARD.encode(key.verifying_key().to_bytes()),
        )
        .unwrap();
        (SignedShareRequest::sign(request, &key).unwrap(), key)
    }

    #[test]
    fn request_digest_is_stable_and_verifies_only_with_its_key() {
        let (signed, key) = request_for();
        let first = signed.digest().unwrap();
        let again = SignedShareRequest::decode(&signed.encode().unwrap()).unwrap();
        assert_eq!(again.digest().unwrap(), first);
        verify_with(&signed, &key.verifying_key());
        let wrong = signing();
        let public = STANDARD.encode(wrong.verifying_key().to_bytes());
        let mut tampered = signed.clone();
        tampered.request.request_public = public.clone();
        tampered.request.request_key_id = request_key_id(&public).unwrap();
        tampered.request.request_fingerprint = request_fingerprint(&public).unwrap();
        assert!(!verify_with(&tampered, &key.verifying_key()));
    }

    fn verify_with(signed: &SignedShareRequest, key: &VerifyingKey) -> bool {
        let Ok(public) = parse_request_public(&signed.request.request_public) else {
            return false;
        };
        let Ok(verifying) = VerifyingKey::from_bytes(&public) else {
            return false;
        };
        if verifying.to_bytes() != key.to_bytes() {
            return false;
        }
        let Ok(signature) = decode_signature(&signed.signature) else {
            return false;
        };
        let Ok(canonical) = signed.request.canonical() else {
            return false;
        };
        let bytes = signed_bytes(SHARE_REQUEST_PREFIX, &canonical);
        verifying.verify(&bytes, &signature).is_ok()
    }

    #[test]
    fn changed_request_fields_and_replay_bindings_are_refused() {
        let (signed, key) = request_for();
        for mutate in [
            |r: &mut ShareRequest| r.secret_name = "OTHER".into(),
            |r: &mut ShareRequest| r.expires_at += 1,
            |r: &mut ShareRequest| r.uses += 1,
            |r: &mut ShareRequest| r.nonce = "1".repeat(32),
            |r: &mut ShareRequest| r.agent_name = "other".into(),
        ] {
            let mut changed = signed.clone();
            mutate(&mut changed.request);
            // A changed request no longer matches its signature; a reshaped
            // request still must not verify against the old signature.
            assert!(changed.verify().is_err());
            assert!(!verify_with(&changed, &key.verifying_key()));
        }
        let other = ShareRequest::new(
            signed.request.request_id.clone(),
            signed.request.nonce.clone(),
            signed.request.created_at,
            signed.request.expires_at,
            signed.request.uses,
            "OTHER",
            "build",
            &signed.request.recipient_public,
            &signed.request.request_public,
        )
        .unwrap();
        let resign = SignedShareRequest::sign(other, &key).unwrap();
        assert_ne!(resign.digest().unwrap(), signed.digest().unwrap());
        // A replayed request with the old id but changed content is distinct.
        assert_ne!(
            resign.request.digest().unwrap(),
            signed.request.digest().unwrap()
        );
    }

    #[test]
    fn decision_signature_uses_the_issuer_domain_and_rejects_changes() {
        let issuer = signing();
        let trusted = issuer.verifying_key().to_bytes();
        let decision = ShareDecision {
            version: 1,
            review_id: "a".repeat(32),
            request_id: "b".repeat(32),
            request_digest: "c".repeat(64),
            review_digest: "d".repeat(64),
            secret_name: "DATABASE_URL".into(),
            agent_name: "build".into(),
            record_id: "e".repeat(32),
            record_version: 1,
            record_digest: "f".repeat(64),
            share_id: "0".repeat(32),
            recipient_key_id: "1".repeat(16),
            recipient_fingerprint: "2".repeat(64),
            outcome: DecisionOutcome::Approved,
            decided_at: 150,
            share_expires_at: 300,
            uses: 1,
            sweep_interval_secs: 3600,
            token_file: Some("token.ksp".into()),
            token_digest: Some("3".repeat(64)),
        };
        let signed = SignedShareDecision::sign(decision.clone(), &issuer).unwrap();
        let encoded = signed.encode().unwrap();
        SignedShareDecision::decode(&encoded, &trusted).unwrap();
        let mut changed = decision;
        changed.record_version = 2;
        let signed_changed = SignedShareDecision::sign(changed, &issuer).unwrap();
        assert_ne!(signed_changed.signature, signed.signature);
        assert!(SignedShareDecision::decode(&signed_changed.encode().unwrap(), &trusted).is_ok());
        let wrong = signing();
        assert!(SignedShareDecision::decode(&encoded, &wrong.verifying_key().to_bytes()).is_err());
        let mut tampered = signed.clone();
        tampered.decision.uses = 99;
        assert!(SignedShareDecision::decode(&tampered.encode().unwrap(), &trusted).is_err());
    }

    #[test]
    fn review_and_enrollment_validate_and_deny_unsupported_versions() {
        let (signed, _) = request_for();
        let request = &signed.request;
        let review = CliShareReview {
            version: 1,
            review_id: "a".repeat(32),
            request_id: request.request_id.clone(),
            request_digest: request.digest().unwrap(),
            request_nonce: request.nonce.clone(),
            secret_name: request.secret_name.clone(),
            agent_name: request.agent_name.clone(),
            recipient_public: request.recipient_public.clone(),
            recipient_key_id: request.recipient_key_id.clone(),
            recipient_fingerprint: request.recipient_fingerprint.clone(),
            request_public: request.request_public.clone(),
            request_key_id: request.request_key_id.clone(),
            request_fingerprint: request.request_fingerprint.clone(),
            record_id: "b".repeat(32),
            record_version: 1,
            record_digest: "c".repeat(64),
            share_id: "d".repeat(32),
            share_expires_at: 300,
            uses: 1,
            sweep_interval_secs: 3600,
            created_at: 100,
            expires_at: 200,
        };
        review.validate().unwrap();
        let mut old = review.clone();
        old.version = 2;
        assert_eq!(old.validate(), Err(ShareError::UnsupportedVersion(2)));
        let enrollment = AgentEnrollment::from_publics(
            &request.agent_name,
            &request.recipient_public,
            &request.request_public,
            1,
        )
        .unwrap();
        enrollment_matches_request(&enrollment, request).unwrap();
        let mut republished = enrollment.clone();
        republished.created_at += 1;
        assert_ne!(
            enrollment.review_digest().unwrap(),
            republished.review_digest().unwrap()
        );
        let mut wrong = enrollment.clone();
        wrong.request_public = STANDARD.encode(signing().verifying_key().to_bytes());
        assert!(wrong.validate().is_err());
        assert!(wrong.review_digest().is_err());
    }

    #[test]
    fn contracts_never_serialize_a_secret_value_or_key() {
        let (signed, _) = request_for();
        let text = signed.encode().unwrap();
        for forbidden in [
            "password",
            "passphrase",
            "vault_key",
            "secret_value",
            "private",
            "postgres://",
        ] {
            assert!(
                !text.to_ascii_lowercase().contains(forbidden),
                "request exposed {forbidden}: {text}"
            );
        }
    }
}
