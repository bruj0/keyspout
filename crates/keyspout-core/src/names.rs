//! The sealed name index: a map from each user-visible secret name to a
//! random opaque directory id, stored encrypted under the vault content key.
//!
//! Without the vault key the file is opaque, so a listing of records cannot
//! reveal names to someone who can read the directory.

use std::collections::BTreeMap;

use thiserror::Error;

use crate::crypto::{self, CryptoError, Sealed};

/// Problems sealing or opening the name index.
#[derive(Debug, Error)]
pub enum NamesError {
    #[error("the name index could not be opened: wrong vault key or changed data")]
    Open,
    #[error("the name index is not valid")]
    Invalid,
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// Encode the approved plaintext name-to-record-id index for the Protected
/// store. Names are public metadata; Record directories stay private.
pub fn encode_plain_names(map: &BTreeMap<String, String>) -> Result<Vec<u8>, NamesError> {
    for (name, id) in map {
        if !valid_name(name) || !valid_id(id) {
            return Err(NamesError::Invalid);
        }
    }
    serde_json::to_vec(map).map_err(|_| NamesError::Invalid)
}

/// Decode and validate a plaintext name index.
pub fn decode_plain_names(bytes: &[u8]) -> Result<BTreeMap<String, String>, NamesError> {
    let map: BTreeMap<String, String> =
        serde_json::from_slice(bytes).map_err(|_| NamesError::Invalid)?;
    for (name, id) in &map {
        if !valid_name(name) || !valid_id(id) {
            return Err(NamesError::Invalid);
        }
    }
    Ok(map)
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn aad(vault_id: &str) -> Vec<u8> {
    let mut out = b"keyspout names v1:".to_vec();
    out.extend_from_slice(vault_id.as_bytes());
    out
}

/// Seal the name-to-id map under the vault content key.
pub fn seal_names(
    key: &[u8; 32],
    vault_id: &str,
    map: &BTreeMap<String, String>,
) -> Result<Sealed, NamesError> {
    let bytes = serde_json::to_vec(map).map_err(|_| NamesError::Invalid)?;
    crypto::seal(key, &aad(vault_id), &bytes).map_err(NamesError::from)
}

/// Open the sealed name-to-id map.
pub fn open_names(
    key: &[u8; 32],
    vault_id: &str,
    sealed: &Sealed,
) -> Result<BTreeMap<String, String>, NamesError> {
    let bytes = crypto::open(key, &aad(vault_id), sealed).map_err(|_| NamesError::Open)?;
    serde_json::from_slice(&bytes).map_err(|_| NamesError::Invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_index_round_trips_and_refuses_another_key() {
        let key = [3u8; 32];
        let mut map = BTreeMap::new();
        map.insert(
            "DATABASE_URL".to_string(),
            "0123456789abcdef0123456789abcdef".to_string(),
        );
        let sealed = seal_names(&key, "vault-1", &map).unwrap();
        assert_eq!(open_names(&key, "vault-1", &sealed).unwrap(), map);
        assert!(open_names(&[4u8; 32], "vault-1", &sealed).is_err());
        assert!(open_names(&key, "vault-2", &sealed).is_err());
        // The sealed bytes do not expose a name.
        let text = serde_json::to_string(&sealed).unwrap();
        assert!(!text.contains("DATABASE_URL"));
    }

    #[test]
    fn plaintext_index_round_trips_and_refuses_bad_shapes() {
        let mut map = BTreeMap::new();
        map.insert(
            "DATABASE_URL".to_string(),
            "0123456789abcdef0123456789abcdef".to_string(),
        );
        let bytes = encode_plain_names(&map).unwrap();
        assert_eq!(decode_plain_names(&bytes).unwrap(), map);
        let mut bad = map.clone();
        bad.insert("bad name".into(), "0123456789abcdef0123456789abcdef".into());
        assert!(encode_plain_names(&bad).is_err());
        assert!(decode_plain_names(br#"{\"A\":\"short\"}"#).is_err());
    }
}
