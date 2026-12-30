//! The vault: one password, one content key, one id.
//!
//! The password is stretched with Argon2id into a key-encryption key. That
//! key wraps a random content key. Every secret in the vault is sealed under
//! the content key, so a password change re-wraps one key and touches no
//! secret.

use crate::crypto::{self, CryptoError, Sealed};
use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Problems creating or unlocking a vault.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("the vault password is empty")]
    EmptyPassword,
    #[error("the password does not open this vault")]
    WrongPassword,
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("could not encode the key-encryption key: {0}")]
    Kdf(String),
}

/// The on-disk vault. Holds no secret value, only the wrapped content key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultFile {
    pub version: u32,
    pub id: String,
    pub salt: Vec<u8>,
    pub wrapped_key: Sealed,
}

/// An unlocked vault. Zeroed on drop; never printed.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Vault {
    #[zeroize(skip)]
    pub id: String,
    pub key: [u8; 32],
}

impl Vault {
    /// Create a new vault from a password.
    pub fn create(password: &str) -> Result<(VaultFile, Vault), VaultError> {
        if password.is_empty() {
            return Err(VaultError::EmptyPassword);
        }
        let salt = crypto::random_bytes(16)?;
        let id = crypto::random_hex(16)?;
        let mut kek = derive_kek(password, &salt)?;
        let content_key: [u8; 32] = crypto::random_bytes(32)?
            .try_into()
            .map_err(|_| CryptoError::Random)?;
        let wrapped = crypto::seal(&kek, id.as_bytes(), &content_key)?;
        kek.zeroize();
        Ok((
            VaultFile {
                version: 1,
                id: id.clone(),
                salt,
                wrapped_key: wrapped,
            },
            Vault {
                id,
                key: content_key,
            },
        ))
    }

    /// Unlock an existing vault with its password.
    pub fn open(file: &VaultFile, password: &str) -> Result<Vault, VaultError> {
        if password.is_empty() {
            return Err(VaultError::EmptyPassword);
        }
        let mut kek = derive_kek(password, &file.salt)?;
        let unwrapped = crypto::open(&kek, file.id.as_bytes(), &file.wrapped_key)
            .map_err(|_| VaultError::WrongPassword)?;
        kek.zeroize();
        let key: [u8; 32] = unwrapped
            .try_into()
            .map_err(|_| VaultError::WrongPassword)?;
        Ok(Vault {
            id: file.id.clone(),
            key,
        })
    }
}

/// Stretch a password into a 32-byte key-encryption key.
///
/// Parameters are the Argon2id defaults of the `argon2` crate (19 MiB, 2
/// passes), which keeps setup quick on a laptop while costing an attacker
/// memory per guess.
fn derive_kek(password: &str, salt: &[u8]) -> Result<[u8; 32], VaultError> {
    let params = Params::default();
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon
        .hash_password_into(password.as_bytes(), salt, &mut out)
        .map_err(|e| VaultError::Kdf(e.to_string()))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vault_opens_with_its_own_password_only() {
        let (file, vault) = Vault::create("correct horse").unwrap();
        let again = Vault::open(&file, "correct horse").unwrap();
        assert_eq!(vault.id, again.id);
        assert_eq!(vault.key, again.key);
        assert!(Vault::open(&file, "wrong").is_err());
    }

    #[test]
    fn an_empty_password_is_refused() {
        assert!(Vault::create("").is_err());
    }
}
