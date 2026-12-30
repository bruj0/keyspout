//! Agent-held keys in the Operator home.
//!
//! An agent has two key pairs: X25519 for opening recipient-sealed tokens and
//! Ed25519 for signing Share Requests. The private halves stay only in a
//! per-agent private directory under the Operator home with mode 0600;
//! Keyspout receives only the public halves in an enrollment.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use keyspout_core::agent::{self, Agent, AgentKeyFile, RequestSigningKeyFile};
use keyspout_core::share::AgentEnrollment;
use keyspout_store::write_private;

use crate::ops::KspError;
use crate::protected;

/// Directory under the Operator home holding every agent's private keys.
pub const AGENT_ROOT_DIR: &str = ".keyspout-agents";

/// The loaded key material for one agent.
pub struct AgentKeys {
    pub name: String,
    pub recipient_file: AgentKeyFile,
    pub request_file: RequestSigningKeyFile,
}

impl AgentKeys {
    pub fn recipient(&self) -> Result<Agent, KspError> {
        self.recipient_file
            .open()
            .map_err(|e| KspError::Format(format!("the agent recipient key is not valid: {e}")))
    }

    pub fn recipient_public(&self) -> &str {
        &self.recipient_file.public
    }

    pub fn request_public(&self) -> &str {
        &self.request_file.public
    }

    pub fn enrollment(&self, created_at: u64) -> Result<AgentEnrollment, KspError> {
        AgentEnrollment::from_publics(
            &self.name,
            self.recipient_public(),
            self.request_public(),
            created_at,
        )
        .map_err(|e| KspError::Format(e.to_string()))
    }
}

pub fn agent_root(home: &Path) -> PathBuf {
    home.join(AGENT_ROOT_DIR)
}

fn uid() -> u32 {
    protected::current_uid()
}

fn ensure_private_dir(path: &Path) -> Result<(), KspError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || !meta.is_dir()
                || meta.uid() != uid()
                || meta.mode() & 0o777 != 0o700
            {
                return Err(KspError::Usage(format!(
                    "{} must be a private 0700 directory owned by this account",
                    path.display()
                )));
            }
            if keyspout_store::has_extended_acl(path)? {
                return Err(KspError::Usage(format!(
                    "{} must not carry an extended ACL",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(path)
                .map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                .map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
            ensure_private_dir(path)
        }
        Err(e) => Err(KspError::Io(format!("{}: {e}", path.display()))),
    }
}

/// The private directory for one agent: `<home>/.keyspout-agents/<name>`.
pub fn agent_dir(home: &Path, name: &str) -> Result<PathBuf, KspError> {
    if !agent::valid_name(name) {
        return Err(KspError::Usage(format!(
            "'{name}' is not a valid agent name"
        )));
    }
    Ok(agent_root(home).join(name))
}

pub fn ensure_agent_dir(home: &Path, name: &str) -> Result<PathBuf, KspError> {
    ensure_private_dir(&agent_root(home))?;
    let dir = agent_dir(home, name)?;
    ensure_private_dir(&dir)?;
    Ok(dir)
}

fn recipient_path(dir: &Path) -> PathBuf {
    dir.join("recipient.key")
}

fn request_path(dir: &Path) -> PathBuf {
    dir.join("request.key")
}

fn read_private_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, KspError> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(KspError::Usage(format!(
            "{} is not a regular private key file",
            path.display()
        )));
    }
    if meta.uid() != uid() || meta.mode() & 0o777 != 0o600 {
        return Err(KspError::Usage(format!(
            "{} must be owned by this account with mode 0600",
            path.display()
        )));
    }
    if keyspout_store::has_extended_acl(path)? {
        return Err(KspError::Usage(format!(
            "{} must not carry an extended ACL",
            path.display()
        )));
    }
    let text =
        fs::read_to_string(path).map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
    serde_json::from_str(&text).map_err(|e| KspError::Format(format!("{}: {e}", path.display())))
}

fn write_key_file<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), KspError> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| KspError::Format(e.to_string()))?;
    write_private(path, &bytes)?;
    Ok(())
}

/// Load existing keys for one agent, refusing an incomplete pair.
pub fn load_existing(home: &Path, name: &str) -> Result<AgentKeys, KspError> {
    let dir = agent_dir(home, name)?;
    ensure_private_dir(&agent_root(home))?;
    ensure_private_dir(&dir)?;
    let recipient_file: AgentKeyFile = read_private_json(&recipient_path(&dir)).map_err(|_| {
        KspError::Usage(format!(
            "no private keys for agent '{name}'; run `ksp agent enroll {name}`"
        ))
    })?;
    let request_file: RequestSigningKeyFile = read_private_json(&request_path(&dir))
        .map_err(|_| KspError::Usage(format!("the request-signing key for agent '{name}' is missing or invalid; run `ksp agent enroll {name}`")))?;
    if recipient_file.name != name || request_file.name != name {
        return Err(KspError::Usage(format!(
            "the key files for agent '{name}' name another agent"
        )));
    }
    recipient_file
        .open()
        .map_err(|e| KspError::Format(format!("the recipient key is not valid: {e}")))?;
    request_file
        .open()
        .map_err(|e| KspError::Format(format!("the request-signing key is not valid: {e}")))?;
    Ok(AgentKeys {
        name: name.to_string(),
        recipient_file,
        request_file,
    })
}

/// Load the agent's keys, generating both pairs on first use.
pub fn load_or_create(home: &Path, name: &str, created_at: u64) -> Result<AgentKeys, KspError> {
    if !agent::valid_name(name) {
        return Err(KspError::Usage(format!(
            "'{name}' is not a valid agent name"
        )));
    }
    let dir = ensure_agent_dir(home, name)?;
    let recipient_file = recipient_path(&dir);
    let request_file = request_path(&dir);
    match (recipient_file.exists(), request_file.exists()) {
        (true, true) => load_existing(home, name),
        (false, false) => {
            let (recipient, _agent) =
                agent::create(name, created_at).map_err(|e| KspError::Usage(e.to_string()))?;
            let signing = RequestSigningKeyFile::create(name, created_at)
                .map_err(|e| KspError::Usage(e.to_string()))?;
            write_key_file(&recipient_file, &recipient)?;
            write_key_file(&request_file, &signing)?;
            ensure_private_dir(&dir)?;
            Ok(AgentKeys {
                name: name.to_string(),
                recipient_file: recipient,
                request_file: signing,
            })
        }
        _ => Err(KspError::Usage(format!(
            "the private key directory for agent '{name}' is incomplete; remove it and enroll again"
        ))),
    }
}

/// Public metadata for one local Operator agent. Never carries private bytes.
#[derive(Debug, Clone)]
pub struct LocalAgent {
    pub name: String,
    pub enrollment: keyspout_core::share::AgentEnrollment,
}

/// List this Operator account's local agents with public-only metadata.
///
/// Only `~/.keyspout-agents/<name>` directories are considered. Each must be
/// a private 0700 directory owned by this account with no extended ACL, and
/// both key files must be present, valid and name the same agent. Incomplete
/// or tampered entries fail closed rather than being invented.
pub fn list_local(home: &Path) -> Result<Vec<LocalAgent>, KspError> {
    let root = agent_root(home);
    match fs::symlink_metadata(&root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(KspError::Io(format!("{}: {e}", root.display()))),
        Ok(_) => ensure_private_dir(&root)?,
    }
    let entries =
        fs::read_dir(&root).map_err(|e| KspError::Io(format!("{}: {e}", root.display())))?;
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| KspError::Io(e.to_string()))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(KspError::Usage(format!(
                "unexpected non-directory entry in the agent key directory: {}",
                path.display()
            )));
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !agent::valid_name(name) {
            return Err(KspError::Usage(format!(
                "invalid agent directory name in the agent key directory: {name}"
            )));
        }
        let keys = load_existing(home, name)?;
        let enrollment = keys.enrollment(keys.recipient_file.created_at)?;
        out.push(LocalAgent {
            name: name.to_string(),
            enrollment,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// The per-agent directory where verified fetched tokens are copied.
pub fn fetched_request_dir(home: &Path, name: &str, request_id: &str) -> Result<PathBuf, KspError> {
    if request_id.len() != 32
        || !request_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(KspError::Usage("invalid request id".into()));
    }
    let dir = agent_dir(home, name)?.join("requests").join(request_id);
    Ok(dir)
}
