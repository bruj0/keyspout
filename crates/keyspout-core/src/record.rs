//! A sealed secret version and the identity it is bound to.
//!
//! The same canonical bytes for a record's identity are the AEAD associated
//! data of its value. Copying a blob to another name, scope or version makes
//! it fail to open.

use crate::crypto::{self, CryptoError, Sealed};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// The identity a sealed value is bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bound<'a> {
    pub vault_id: &'a str,
    pub scope: &'a str,
    pub name: &'a str,
    pub version: u32,
}

impl Bound<'_> {
    /// The associated data: a length-prefixed list, so no field can merge
    /// into its neighbour.
    pub fn aad(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for part in [
            self.vault_id.as_bytes(),
            self.scope.as_bytes(),
            self.name.as_bytes(),
            &self.version.to_be_bytes(),
        ] {
            out.extend_from_slice(&(part.len() as u32).to_be_bytes());
            out.extend_from_slice(part);
        }
        out
    }
}

/// One sealed version of one secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordFile {
    pub version: u32,
    pub sealed: Sealed,
    pub created_at: u64,
}

/// Problems sealing or opening a record.
#[derive(Debug, Error)]
pub enum RecordError {
    #[error("the record could not be opened: its key, name or version does not match")]
    Open,
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// Seal a secret value under the vault key, bound to its identity.
pub fn seal_record(
    vault_key: &[u8; 32],
    bound: &Bound<'_>,
    value: &[u8],
    created_at: u64,
) -> Result<RecordFile, RecordError> {
    let sealed = crypto::seal(vault_key, &bound.aad(), value)?;
    Ok(RecordFile {
        version: bound.version,
        sealed,
        created_at,
    })
}

/// Open a record, checking the binding.
pub fn open_record(
    vault_key: &[u8; 32],
    bound: &Bound<'_>,
    file: &RecordFile,
) -> Result<Vec<u8>, RecordError> {
    if file.version != bound.version {
        return Err(RecordError::Open);
    }
    crypto::open(vault_key, &bound.aad(), &file.sealed).map_err(|_| RecordError::Open)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_opens_only_under_its_own_binding() {
        let key = [7u8; 32];
        let bound = Bound {
            vault_id: "v",
            scope: "personal",
            name: "DATABASE_URL",
            version: 1,
        };
        let rec = seal_record(&key, &bound, b"postgres://x", 10).unwrap();
        assert_eq!(open_record(&key, &bound, &rec).unwrap(), b"postgres://x");

        let other_name = Bound {
            name: "API_KEY",
            ..bound.clone()
        };
        assert!(open_record(&key, &other_name, &rec).is_err());
        let other_version = Bound {
            version: 2,
            ..bound.clone()
        };
        assert!(open_record(&key, &other_version, &rec).is_err());
    }
}
