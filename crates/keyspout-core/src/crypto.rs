//! Symmetric primitives shared by the vault, the record and the token.

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Anything that went wrong at the symmetric layer.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    /// Decryption failed: wrong key, wrong associated data, or a changed byte.
    #[error("could not decrypt: wrong key or changed data")]
    Decrypt,
    /// The random source could not be read.
    #[error("could not read the system random source")]
    Random,
}

/// A ciphertext and the nonce it was sealed under. Both travel together.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Sealed {
    pub nonce: Vec<u8>,
    pub ct: Vec<u8>,
}

/// Fill a buffer from the OS random source.
pub fn random_bytes(len: usize) -> Result<Vec<u8>, CryptoError> {
    let mut out = vec![0u8; len];
    OsRng
        .try_fill_bytes(&mut out)
        .map_err(|_| CryptoError::Random)?;
    Ok(out)
}

/// Random bytes printed as lowercase hex. Used for ids.
pub fn random_hex(len: usize) -> Result<String, CryptoError> {
    Ok(random_bytes(len)?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// SHA-256 of one or more parts.
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// Seal `plain` with a 256-bit key and associated data that must match on open.
pub fn seal(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> Result<Sealed, CryptoError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = random_bytes(12)?;
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plain, aad })
        .map_err(|_| CryptoError::Decrypt)?;
    Ok(Sealed { nonce, ct })
}

/// Open a [`Sealed`] with the same key and associated data it was sealed under.
pub fn open(key: &[u8; 32], aad: &[u8], sealed: &Sealed) -> Result<Vec<u8>, CryptoError> {
    if sealed.nonce.len() != 12 {
        return Err(CryptoError::Decrypt);
    }
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(
            Nonce::from_slice(&sealed.nonce),
            Payload {
                msg: &sealed.ct,
                aad,
            },
        )
        .map_err(|_| CryptoError::Decrypt)
}
