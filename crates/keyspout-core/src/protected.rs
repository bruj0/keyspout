//! Protected mode contracts: binding and discovery shape. Pure data; files
//! and OS identities are owned by the CLI and store crates.

use serde::{Deserialize, Serialize};

/// The fixed account that owns a Protected mode store.
pub const PROTECTED_ACCOUNT: &str = "keyspout";

/// The discovery marker file at the root of the Keyspout app's store.
pub const MARKER_FILE: &str = "protected.json";

/// The only binding shape this release understands. Older or unknown shapes
/// are refused; there is no compatibility path.
pub const BINDING_VERSION: u32 = 2;

/// How a vault is isolated.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Personal,
    Protected,
}

/// The non-secret binding written both inside the protected store and in the
/// discovery marker under the Keyspout app's store root. It names only the
/// Keyspout app and Operator accounts; no administrator account exists in
/// the Protected model.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProtectedBinding {
    pub version: u32,
    pub mode: Mode,
    pub keyspout_account: String,
    pub keyspout_uid: u32,
    pub operator_account: String,
    pub operator_uid: u32,
    pub vault_id: String,
    pub trusted_binary: String,
    pub store_root: String,
    pub issuer_pub: String,
    pub created_at: u64,
}
