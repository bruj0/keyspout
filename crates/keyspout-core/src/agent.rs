//! An agent's key pair. The public half is what a share is sealed to.

use crate::crypto::{self, CryptoError};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

/// Problems creating or reading an agent key.
#[derive(Debug, Error)]
pub enum AgentError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("the agent key file is not valid")]
    Invalid,
    #[error("an agent needs a name of letters, digits, '-' or '_'")]
    BadName,
    #[error("an agent named '{0}' already exists")]
    Exists(String),
}

/// The agent key file, base64 into JSON because it is written to disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentKeyFile {
    pub version: u32,
    pub name: String,
    pub created_at: u64,
    /// X25519 secret, 32 bytes.
    pub secret: String,
    /// X25519 public, 32 bytes.
    pub public: String,
}

/// An agent in memory. The secret zeroes when dropped through its `StaticSecret`.
pub struct Agent {
    pub name: String,
    pub created_at: u64,
    pub secret: StaticSecret,
    pub public: PublicKey,
}

impl AgentKeyFile {
    pub fn from_bytes(name: &str, secret: &[u8; 32], created_at: u64) -> Self {
        let pk = PublicKey::from(&StaticSecret::from(*secret));
        Self {
            version: 1,
            name: name.to_string(),
            created_at,
            secret: STANDARD.encode(secret),
            public: STANDARD.encode(pk.as_bytes()),
        }
    }

    pub fn open(&self) -> Result<Agent, AgentError> {
        let secret_bytes = STANDARD
            .decode(&self.secret)
            .map_err(|_| AgentError::Invalid)?;
        let public_bytes = STANDARD
            .decode(&self.public)
            .map_err(|_| AgentError::Invalid)?;
        let secret: [u8; 32] = secret_bytes.try_into().map_err(|_| AgentError::Invalid)?;
        let expected: [u8; 32] = public_bytes.try_into().map_err(|_| AgentError::Invalid)?;
        let sk = StaticSecret::from(secret);
        let pk = PublicKey::from(&sk);
        if pk.as_bytes() != &expected {
            return Err(AgentError::Invalid);
        }
        Ok(Agent {
            name: self.name.clone(),
            created_at: self.created_at,
            secret: sk,
            public: pk,
        })
    }
}

/// A valid agent name: letters, digits, '-' and '_', 1 to 64 characters.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Create a new agent key pair.
pub fn create(name: &str, created_at: u64) -> Result<(AgentKeyFile, Agent), AgentError> {
    if !valid_name(name) {
        return Err(AgentError::BadName);
    }
    let secret: [u8; 32] = crypto::random_bytes(32)?
        .try_into()
        .map_err(|_| AgentError::Crypto(CryptoError::Random))?;
    let sk = StaticSecret::from(secret);
    let pk = PublicKey::from(&sk);
    let file = AgentKeyFile::from_bytes(name, &secret, created_at);
    Ok((
        file,
        Agent {
            name: name.to_string(),
            created_at,
            secret: sk,
            public: pk,
        },
    ))
}

/// Parse a public key written base64.
pub fn parse_public(b64: &str) -> Result<PublicKey, AgentError> {
    let bytes = STANDARD.decode(b64).map_err(|_| AgentError::Invalid)?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| AgentError::Invalid)?;
    // Reject the low-order points that make the shared secret zero.
    if arr == [0u8; 32] {
        return Err(AgentError::Invalid);
    }
    Ok(PublicKey::from(arr))
}

/// An agent's separate Ed25519 request-signing key file. The seed is the
/// private half and stays in the Operator home; only `public` is enrolled
/// with Keyspout.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestSigningKeyFile {
    pub version: u32,
    pub name: String,
    pub created_at: u64,
    /// Ed25519 seed, base64, 32 bytes.
    pub seed: String,
    /// Ed25519 public key, base64, 32 bytes.
    pub public: String,
}

impl Drop for RequestSigningKeyFile {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl RequestSigningKeyFile {
    pub fn from_seed(name: &str, seed: &[u8; 32], created_at: u64) -> Result<Self, AgentError> {
        if !valid_name(name) {
            return Err(AgentError::BadName);
        }
        let signing = SigningKey::from_bytes(seed);
        Ok(Self {
            version: 1,
            name: name.to_string(),
            created_at,
            seed: STANDARD.encode(seed),
            public: STANDARD.encode(signing.verifying_key().to_bytes()),
        })
    }

    pub fn create(name: &str, created_at: u64) -> Result<Self, AgentError> {
        let seed: [u8; 32] = crypto::random_bytes(32)?
            .try_into()
            .map_err(|_| AgentError::Crypto(CryptoError::Random))?;
        Self::from_seed(name, &seed, created_at)
    }

    pub fn open(&self) -> Result<SigningKey, AgentError> {
        let seed_bytes = STANDARD
            .decode(&self.seed)
            .map_err(|_| AgentError::Invalid)?;
        let public_bytes = STANDARD
            .decode(&self.public)
            .map_err(|_| AgentError::Invalid)?;
        let seed: [u8; 32] = seed_bytes.try_into().map_err(|_| AgentError::Invalid)?;
        let expected: [u8; 32] = public_bytes.try_into().map_err(|_| AgentError::Invalid)?;
        let signing = SigningKey::from_bytes(&seed);
        if signing.verifying_key().to_bytes() != expected {
            return Err(AgentError::Invalid);
        }
        VerifyingKey::from_bytes(&expected).map_err(|_| AgentError::Invalid)?;
        Ok(signing)
    }
}

/// A stable key id derived from the public key: 16 lowercase hex characters.
pub fn key_id(public_b64: &str) -> Result<String, AgentError> {
    let bytes = STANDARD
        .decode(public_b64)
        .map_err(|_| AgentError::Invalid)?;
    let digest = crate::crypto::sha256(&[b"keyspout agent key id v1:", &bytes]);
    Ok(digest[..8].iter().map(|b| format!("{b:02x}")).collect())
}

/// A full public-key fingerprint, 64 lowercase hex characters.
pub fn fingerprint(public_b64: &str) -> Result<String, AgentError> {
    let bytes = STANDARD
        .decode(public_b64)
        .map_err(|_| AgentError::Invalid)?;
    let digest = crate::crypto::sha256(&[b"keyspout agent fingerprint v1:", &bytes]);
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_agent_file_reopens_to_the_same_public_key() {
        let (file, agent) = create("cursor", 1).unwrap();
        let opened = file.open().unwrap();
        assert_eq!(opened.public.as_bytes(), agent.public.as_bytes());
    }

    #[test]
    fn a_bad_name_is_refused() {
        assert!(create("has space", 1).is_err());
        assert!(create("", 1).is_err());
    }
}
