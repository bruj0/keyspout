//! Sealing, opening and binding for Keyspout.
//!
//! This crate holds the value. It knows nothing about files, terminals,
//! HTTP or the store layout. Three things live here:
//!
//! - a vault: a password unlocks an Argon2id key that wraps a random content
//!   key, which seals every secret in that vault;
//! - a record: a secret value sealed under the content key, bound to the
//!   vault, owner, scope, name and version through the AEAD associated data;
//! - a token: a share sealed to one agent's X25519 public key, carrying an
//!   expiry and a use count.

pub mod agent;
pub mod crypto;
pub mod names;
pub mod protected;
pub mod record;
pub mod share;
pub mod token;
pub mod vault;

pub use agent::{Agent, AgentKeyFile};
pub use protected::{Mode, ProtectedBinding};
pub use record::{Bound, RecordFile};
pub use token::{Token, TokenHeader};
pub use vault::{Vault, VaultFile};
