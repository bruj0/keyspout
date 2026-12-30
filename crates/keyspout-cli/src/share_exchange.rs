//! The serverless file exchange between the Operator account and the
//! Keyspout app account.
//!
//! `/Users/Shared/keyspout-requests/` is Operator-owned and
//! `/Users/Shared/keyspout-responses/` is Keyspout-owned. Both roots, every
//! parent directory below them and every file carry an explicit per-account
//! read ACL; neither owner grants write or delete to the peer. Every write is
//! an atomic replacement through a unique temporary sibling. Every read
//! rejects symlinks, special files, unexpected owners, unsafe modes and
//! unexpected ACLs before opening the file.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::ops::KspError;
use crate::protected;

pub const DEFAULT_REQUESTS_ROOT: &str = "/Users/Shared/keyspout-requests";
pub const DEFAULT_RESPONSES_ROOT: &str = "/Users/Shared/keyspout-responses";

pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
pub const MAX_DECISION_BYTES: usize = 16 * 1024;
pub const MAX_TOKEN_BYTES: usize = 64 * 1024;
pub const MAX_ENTRIES_PER_AGENT: usize = 256;
const MAX_AGENTS_SCANNED: usize = 256;

static EXCHANGE_TMP: AtomicU64 = AtomicU64::new(0);

/// One account pair and the two exchange roots.
#[derive(Debug, Clone)]
pub struct Exchange {
    pub requests_root: PathBuf,
    pub responses_root: PathBuf,
    pub keyspout_account: String,
    pub keyspout_uid: u32,
    pub operator_account: String,
    pub operator_uid: u32,
}

pub fn valid_agent_name(name: &str) -> bool {
    keyspout_core::agent::valid_name(name)
}

pub fn valid_request_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Exchange {
    pub fn default_paths() -> (PathBuf, PathBuf) {
        if protected::test_build()
            && let Ok(root) = std::env::var("KSP_PROTECTED_TEST_EXCHANGE_ROOT")
            && !root.is_empty()
        {
            let root = PathBuf::from(root);
            return (root.join("requests"), root.join("responses"));
        }
        (
            PathBuf::from(DEFAULT_REQUESTS_ROOT),
            PathBuf::from(DEFAULT_RESPONSES_ROOT),
        )
    }

    pub fn for_discovery(discovery: &protected::Discovery) -> Self {
        let (requests, responses) = Self::default_paths();
        Self {
            requests_root: requests,
            responses_root: responses,
            keyspout_account: discovery.binding.keyspout_account.clone(),
            keyspout_uid: discovery.binding.keyspout_uid,
            operator_account: discovery.binding.operator_account.clone(),
            operator_uid: discovery.binding.operator_uid,
        }
    }

    pub fn requests_agent_dir(&self, agent: &str) -> Result<PathBuf, KspError> {
        if !valid_agent_name(agent) {
            return Err(KspError::Usage(format!(
                "'{agent}' is not a valid agent name"
            )));
        }
        Ok(self.requests_root.join(agent))
    }

    #[cfg(test)]
    pub fn request_path(&self, agent: &str, request_id: &str) -> Result<PathBuf, KspError> {
        if !valid_request_id(request_id) {
            return Err(KspError::Usage("invalid request id".into()));
        }
        Ok(self
            .requests_agent_dir(agent)?
            .join(format!("{request_id}.json")))
    }

    pub fn response_dir(&self, agent: &str, request_id: &str) -> Result<PathBuf, KspError> {
        if !valid_agent_name(agent) || !valid_request_id(request_id) {
            return Err(KspError::Usage("invalid agent name or request id".into()));
        }
        Ok(self.responses_root.join(agent).join(request_id))
    }

    pub fn decision_path(&self, agent: &str, request_id: &str) -> Result<PathBuf, KspError> {
        Ok(self.response_dir(agent, request_id)?.join("decision.json"))
    }

    pub fn token_path(&self, agent: &str, request_id: &str) -> Result<PathBuf, KspError> {
        Ok(self.response_dir(agent, request_id)?.join("token.ksp"))
    }

    // ---- operator side: owned request tree ----

    pub fn ensure_operator_request_dirs(&self, agent: &str) -> Result<PathBuf, KspError> {
        if protected::current_uid() != self.operator_uid {
            return Err(KspError::Usage(
                "the request tree must be written by the Operator account".into(),
            ));
        }
        ensure_owned_dir(
            &self.requests_root,
            self.operator_uid,
            &self.keyspout_account,
        )?;
        let dir = self.requests_agent_dir(agent)?;
        ensure_owned_dir(&dir, self.operator_uid, &self.keyspout_account)?;
        Ok(dir)
    }

    /// Write one Operator-owned request or enrollment file atomically and
    /// grant the Keyspout account read access before the rename.
    pub fn write_request_file(
        &self,
        agent: &str,
        name: &str,
        bytes: &[u8],
    ) -> Result<PathBuf, KspError> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(KspError::Usage("the request is too large".into()));
        }
        if !valid_agent_name(agent) {
            return Err(KspError::Usage("invalid agent name".into()));
        }
        let valid_name = name == "enroll.json"
            || (name.ends_with(".json") && valid_request_id(name.trim_end_matches(".json")));
        if !valid_name {
            return Err(KspError::Usage("invalid request file name".into()));
        }
        let dir = self.ensure_operator_request_dirs(agent)?;
        self.check_agent_capacity(&dir)?;
        let path = dir.join(name);
        reject_existing_symlink(&path)?;
        write_file_with_acl(&path, bytes, self.operator_uid, &self.keyspout_account)?;
        Ok(path)
    }

    // ---- keyspout side: owned response tree ----

    pub fn ensure_keyspout_response_dirs(
        &self,
        agent: &str,
        request_id: &str,
    ) -> Result<PathBuf, KspError> {
        if protected::current_uid() != self.keyspout_uid {
            return Err(KspError::Usage(
                "the response tree must be written by the Keyspout app account".into(),
            ));
        }
        ensure_owned_dir(
            &self.responses_root,
            self.keyspout_uid,
            &self.operator_account,
        )?;
        let agent_dir = self.responses_root.join(agent);
        ensure_owned_dir(&agent_dir, self.keyspout_uid, &self.operator_account)?;
        let dir = self.response_dir(agent, request_id)?;
        ensure_owned_dir(&dir, self.keyspout_uid, &self.operator_account)?;
        Ok(dir)
    }

    pub fn write_decision_file(
        &self,
        agent: &str,
        request_id: &str,
        bytes: &[u8],
    ) -> Result<PathBuf, KspError> {
        if bytes.len() > MAX_DECISION_BYTES {
            return Err(KspError::Usage("the decision is too large".into()));
        }
        let dir = self.ensure_keyspout_response_dirs(agent, request_id)?;
        let path = self.decision_path(agent, request_id)?;
        reject_existing_symlink(&path)?;
        write_file_with_acl(&path, bytes, self.keyspout_uid, &self.operator_account)?;
        // Revalidate the directory after the write.
        ensure_owned_dir(&dir, self.keyspout_uid, &self.operator_account)?;
        Ok(path)
    }

    pub fn write_token_file(
        &self,
        agent: &str,
        request_id: &str,
        bytes: &[u8],
    ) -> Result<PathBuf, KspError> {
        if bytes.len() > MAX_TOKEN_BYTES {
            return Err(KspError::Usage("the token is too large".into()));
        }
        let dir = self.ensure_keyspout_response_dirs(agent, request_id)?;
        let path = self.token_path(agent, request_id)?;
        reject_existing_symlink(&path)?;
        write_file_with_acl(&path, bytes, self.keyspout_uid, &self.operator_account)?;
        ensure_owned_dir(&dir, self.keyspout_uid, &self.operator_account)?;
        Ok(path)
    }

    // ---- reads with ownership and ACL validation ----

    /// Read and validate one Operator-owned request file as Keyspout.
    pub fn read_request_file(&self, agent: &str, name: &str) -> Result<Vec<u8>, KspError> {
        if protected::current_uid() != self.keyspout_uid {
            return Err(KspError::Usage(
                "requests are read by the Keyspout app account".into(),
            ));
        }
        validate_root(
            &self.requests_root,
            self.operator_uid,
            &self.keyspout_account,
        )?;
        let dir = self.requests_agent_dir(agent)?;
        validate_dir(&dir, self.operator_uid, &self.keyspout_account)?;
        let path = dir.join(name);
        read_owned_file(
            &path,
            self.operator_uid,
            &self.keyspout_account,
            MAX_REQUEST_BYTES,
        )
    }

    /// Read one Operator-owned request file as the Operator itself.
    pub fn read_own_request_file(&self, agent: &str, name: &str) -> Result<Vec<u8>, KspError> {
        if protected::current_uid() != self.operator_uid {
            return Err(KspError::Usage(
                "requests are written and read by the Operator account".into(),
            ));
        }
        validate_root(
            &self.requests_root,
            self.operator_uid,
            &self.keyspout_account,
        )?;
        let dir = self.requests_agent_dir(agent)?;
        validate_dir(&dir, self.operator_uid, &self.keyspout_account)?;
        let path = dir.join(name);
        read_owned_file(
            &path,
            self.operator_uid,
            &self.keyspout_account,
            MAX_REQUEST_BYTES,
        )
    }

    /// Write the Operator-owned public enrollment request for one agent.
    pub fn write_enrollment_request(&self, agent: &str, bytes: &[u8]) -> Result<PathBuf, KspError> {
        self.write_request_file(agent, "enroll.json", bytes)
    }

    /// Read an Operator-owned public enrollment request as Keyspout.
    pub fn read_enrollment_request(&self, agent: &str) -> Result<Option<Vec<u8>>, KspError> {
        if protected::current_uid() != self.keyspout_uid {
            return Err(KspError::Usage(
                "enrollment requests are read by the Keyspout app account".into(),
            ));
        }
        validate_root(
            &self.requests_root,
            self.operator_uid,
            &self.keyspout_account,
        )?;
        let dir = self.requests_agent_dir(agent)?;
        validate_dir(&dir, self.operator_uid, &self.keyspout_account)?;
        let path = dir.join("enroll.json");
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(KspError::Io(format!("{}: {e}", path.display()))),
            Ok(_) => read_owned_file(
                &path,
                self.operator_uid,
                &self.keyspout_account,
                MAX_REQUEST_BYTES,
            )
            .map(Some),
        }
    }

    /// Read the Operator-owned public enrollment request for one agent as the
    /// Operator. A missing exchange root or agent directory means no request.
    pub fn read_own_enrollment_request(&self, agent: &str) -> Result<Option<Vec<u8>>, KspError> {
        if protected::current_uid() != self.operator_uid {
            return Err(KspError::Usage(
                "enrollment requests are written and read by the Operator account".into(),
            ));
        }
        match fs::symlink_metadata(&self.requests_root) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(KspError::Io(format!(
                    "{}: {e}",
                    self.requests_root.display()
                )));
            }
            Ok(_) => {}
        }
        validate_root(
            &self.requests_root,
            self.operator_uid,
            &self.keyspout_account,
        )?;
        let dir = self.requests_agent_dir(agent)?;
        match fs::symlink_metadata(&dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(KspError::Io(format!("{}: {e}", dir.display()))),
            Ok(_) => {}
        }
        validate_dir(&dir, self.operator_uid, &self.keyspout_account)?;
        let path = dir.join("enroll.json");
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(KspError::Io(format!("{}: {e}", path.display()))),
            Ok(_) => read_owned_file(
                &path,
                self.operator_uid,
                &self.keyspout_account,
                MAX_REQUEST_BYTES,
            )
            .map(Some),
        }
    }

    /// List this Operator's own `<request-id>.json` files, optionally for one
    /// agent. Only the Operator-owned request tree is read; hidden files and
    /// unsafe entries are refused rather than skipped.
    pub fn list_own_request_entries(
        &self,
        agent: Option<&str>,
    ) -> Result<Vec<(String, String)>, KspError> {
        if protected::current_uid() != self.operator_uid {
            return Err(KspError::Usage(
                "requests are listed by the Operator account".into(),
            ));
        }
        match fs::symlink_metadata(&self.requests_root) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(KspError::Io(format!(
                    "{}: {e}",
                    self.requests_root.display()
                )));
            }
            Ok(_) => {}
        }
        validate_root(
            &self.requests_root,
            self.operator_uid,
            &self.keyspout_account,
        )?;
        let mut out = Vec::new();
        if let Some(agent) = agent {
            if !valid_agent_name(agent) {
                return Err(KspError::Usage(format!(
                    "'{agent}' is not a valid agent name"
                )));
            }
            let dir = self.requests_agent_dir(agent)?;
            match fs::symlink_metadata(&dir) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
                Err(e) => return Err(KspError::Io(format!("{}: {e}", dir.display()))),
                Ok(_) => {}
            }
            self.collect_own_agent_requests(agent, &dir, &mut out)?;
            out.sort_by(|a, b| a.1.cmp(&b.1));
            return Ok(out);
        }
        let agents = fs::read_dir(&self.requests_root)
            .map_err(|e| KspError::Io(format!("{}: {e}", self.requests_root.display())))?;
        let mut agent_count = 0usize;
        for entry in agents {
            let entry = entry.map_err(|e| KspError::Io(e.to_string()))?;
            agent_count += 1;
            if agent_count > MAX_AGENTS_SCANNED {
                return Err(KspError::Usage(
                    "too many agent directories in the request tree".into(),
                ));
            }
            let dir = entry.path();
            let meta = fs::symlink_metadata(&dir)
                .map_err(|e| KspError::Io(format!("{}: {e}", dir.display())))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(KspError::Usage(format!(
                    "unexpected non-directory entry in the request tree: {}",
                    dir.display()
                )));
            }
            let Some(agent) = dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !valid_agent_name(agent) {
                return Err(KspError::Usage(format!(
                    "invalid agent directory in the request tree: {agent}"
                )));
            }
            validate_dir(&dir, self.operator_uid, &self.keyspout_account)?;
            self.collect_own_agent_requests(agent, &dir, &mut out)?;
        }
        out.sort_by(|a, b| a.1.cmp(&b.1));
        Ok(out)
    }

    fn collect_own_agent_requests(
        &self,
        agent: &str,
        dir: &Path,
        out: &mut Vec<(String, String)>,
    ) -> Result<(), KspError> {
        validate_dir(dir, self.operator_uid, &self.keyspout_account)?;
        let files =
            fs::read_dir(dir).map_err(|e| KspError::Io(format!("{}: {e}", dir.display())))?;
        let mut count = 0usize;
        for file in files {
            let file = file.map_err(|e| KspError::Io(e.to_string()))?;
            count += 1;
            if count > MAX_ENTRIES_PER_AGENT {
                return Err(KspError::Usage(format!(
                    "agent '{agent}' has too many request files"
                )));
            }
            let path = file.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name == "enroll.json" {
                continue;
            }
            let Some(stem) = name.strip_suffix(".json") else {
                return Err(KspError::Usage(format!(
                    "unexpected file in request tree: {}",
                    path.display()
                )));
            };
            if !valid_request_id(stem) {
                return Err(KspError::Usage(format!(
                    "unexpected file in request tree: {}",
                    path.display()
                )));
            }
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(KspError::Usage(format!(
                    "unexpected non-file entry in request tree: {}",
                    path.display()
                )));
            }
            out.push((agent.to_string(), stem.to_string()));
        }
        Ok(())
    }

    /// Reuse the same account, directory, ACL and scan limits for both lists.
    pub fn request_agents(&self) -> Result<Vec<String>, KspError> {
        if protected::current_uid() != self.keyspout_uid {
            return Err(KspError::Usage(
                "requests are listed by the Keyspout app account".into(),
            ));
        }
        validate_root(
            &self.requests_root,
            self.operator_uid,
            &self.keyspout_account,
        )?;
        let mut names = Vec::new();
        let agents = fs::read_dir(&self.requests_root)
            .map_err(|e| KspError::Io(format!("{}: {e}", self.requests_root.display())))?;
        let mut agent_count = 0usize;
        for entry in agents {
            let entry = entry.map_err(|e| KspError::Io(e.to_string()))?;
            agent_count += 1;
            if agent_count > MAX_AGENTS_SCANNED {
                return Err(KspError::Usage(
                    "too many agent directories in the request tree".into(),
                ));
            }
            let dir = entry.path();
            let meta = fs::symlink_metadata(&dir)
                .map_err(|e| KspError::Io(format!("{}: {e}", dir.display())))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(KspError::Usage(format!(
                    "unexpected non-directory entry in the request tree: {}",
                    dir.display()
                )));
            }
            let Some(agent) = dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !valid_agent_name(agent) {
                return Err(KspError::Usage(format!(
                    "invalid agent directory in the request tree: {agent}"
                )));
            }
            validate_dir(&dir, self.operator_uid, &self.keyspout_account)?;
            names.push(agent.to_owned());
        }
        names.sort();
        Ok(names)
    }

    /// List every `<request-id>.json` file readable as Keyspout. Returns
    /// `(agent, request_id)` pairs sorted by request id, refusing entries
    /// that are not a safe name or regular file.
    pub fn list_request_entries(&self) -> Result<Vec<(String, String)>, KspError> {
        let mut out = Vec::new();
        for agent in self.request_agents()? {
            let dir = self.requests_agent_dir(&agent)?;
            let files =
                fs::read_dir(&dir).map_err(|e| KspError::Io(format!("{}: {e}", dir.display())))?;
            let mut count = 0usize;
            for file in files {
                let file = file.map_err(|e| KspError::Io(e.to_string()))?;
                count += 1;
                if count > MAX_ENTRIES_PER_AGENT {
                    return Err(KspError::Usage(format!(
                        "agent '{agent}' has too many request files"
                    )));
                }
                let path = file.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let Some(stem) = name.strip_suffix(".json") else {
                    return Err(KspError::Usage(format!(
                        "unexpected file in request tree: {}",
                        path.display()
                    )));
                };
                if !valid_request_id(stem) {
                    if name == "enroll.json" {
                        continue;
                    }
                    return Err(KspError::Usage(format!(
                        "unexpected file in request tree: {}",
                        path.display()
                    )));
                }
                let meta = fs::symlink_metadata(&path)
                    .map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(KspError::Usage(format!(
                        "unexpected non-file entry in request tree: {}",
                        path.display()
                    )));
                }
                out.push((agent.to_string(), stem.to_string()));
            }
        }
        out.sort_by(|a, b| a.1.cmp(&b.1));
        Ok(out)
    }

    /// Read and validate one Keyspout-owned response file as the Operator.
    pub fn read_response_file(
        &self,
        agent: &str,
        request_id: &str,
        name: &str,
    ) -> Result<Option<Vec<u8>>, KspError> {
        if protected::current_uid() != self.operator_uid {
            return Err(KspError::Usage(
                "responses are read by the Operator account".into(),
            ));
        }
        let max = match name {
            "decision.json" => MAX_DECISION_BYTES,
            "token.ksp" => MAX_TOKEN_BYTES,
            _ => return Err(KspError::Usage("unknown response file".into())),
        };
        if !self.responses_root.exists() {
            return Ok(None);
        }
        validate_root(
            &self.responses_root,
            self.keyspout_uid,
            &self.operator_account,
        )?;
        let agent_dir = self.responses_root.join(agent);
        if !agent_dir.exists() {
            return Ok(None);
        }
        validate_dir(&agent_dir, self.keyspout_uid, &self.operator_account)?;
        let dir = self.response_dir(agent, request_id)?;
        if !dir.exists() {
            return Ok(None);
        }
        validate_dir(&dir, self.keyspout_uid, &self.operator_account)?;
        let path = dir.join(name);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(KspError::Io(format!("{}: {e}", path.display()))),
            Ok(_) => {
                read_owned_file(&path, self.keyspout_uid, &self.operator_account, max).map(Some)
            }
        }
    }

    /// Read a response file as Keyspout when retrying a committed outcome.
    pub fn read_own_response_file(
        &self,
        agent: &str,
        request_id: &str,
        name: &str,
    ) -> Result<Option<Vec<u8>>, KspError> {
        if protected::current_uid() != self.keyspout_uid {
            return Err(KspError::Usage(
                "responses are written by the Keyspout app account".into(),
            ));
        }
        let max = match name {
            "decision.json" => MAX_DECISION_BYTES,
            "token.ksp" => MAX_TOKEN_BYTES,
            _ => return Err(KspError::Usage("unknown response file".into())),
        };
        if !self.responses_root.exists() {
            return Ok(None);
        }
        validate_root(
            &self.responses_root,
            self.keyspout_uid,
            &self.operator_account,
        )?;
        let dir = self.response_dir(agent, request_id)?;
        if !dir.exists() {
            return Ok(None);
        }
        validate_dir(&dir, self.keyspout_uid, &self.operator_account)?;
        let path = dir.join(name);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(KspError::Io(format!("{}: {e}", path.display()))),
            Ok(_) => {
                read_owned_file(&path, self.keyspout_uid, &self.operator_account, max).map(Some)
            }
        }
    }

    fn check_agent_capacity(&self, dir: &Path) -> Result<(), KspError> {
        let mut count = 0usize;
        let entries =
            fs::read_dir(dir).map_err(|e| KspError::Io(format!("{}: {e}", dir.display())))?;
        for entry in entries {
            let entry = entry.map_err(|e| KspError::Io(e.to_string()))?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with('.') {
                continue;
            }
            count += 1;
        }
        if count >= MAX_ENTRIES_PER_AGENT {
            return Err(KspError::Usage(format!(
                "agent request directory {} reached its file limit",
                dir.display()
            )));
        }
        Ok(())
    }
}

fn reject_existing_symlink(path: &Path) -> Result<(), KspError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => Err(KspError::Usage(
            format!("refusing to replace non-regular path {}", path.display()),
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(KspError::Io(format!("{}: {e}", path.display()))),
    }
}

fn ensure_owned_dir(path: &Path, owner_uid: u32, peer_subject: &str) -> Result<(), KspError> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let parent = path
                .parent()
                .ok_or_else(|| KspError::Usage("the exchange root has no parent".into()))?;
            if !parent.exists() {
                return Err(KspError::Usage(format!(
                    "the exchange parent {} does not exist",
                    parent.display()
                )));
            }
            fs::create_dir(path).map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                .map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
        }
        Err(e) => return Err(KspError::Io(format!("{}: {e}", path.display()))),
    }
    let meta =
        fs::symlink_metadata(path).map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(KspError::Usage(format!(
            "exchange path {} is not a regular directory",
            path.display()
        )));
    }
    if meta.uid() != owner_uid {
        return Err(KspError::Usage(format!(
            "exchange directory {} has owner UID {}, expected {}",
            path.display(),
            meta.uid(),
            owner_uid
        )));
    }
    if meta.mode() & 0o777 != 0o700 {
        return Err(KspError::Usage(format!(
            "exchange directory {} has mode {:o}, expected 0700",
            path.display(),
            meta.mode() & 0o777
        )));
    }
    if !keyspout_store::acl_is_exact(path, peer_subject, &["list", "search"], true)? {
        if protected::current_uid() != owner_uid {
            return Err(KspError::Usage(format!(
                "exchange directory {} does not grant {peer_subject} the expected ACL",
                path.display()
            )));
        }
        // The owner can establish the expected ACL on its own directory.
        keyspout_store::grant_acl(peer_subject, "read,search", path)?;
        if !keyspout_store::acl_is_exact(path, peer_subject, &["list", "search"], true)? {
            return Err(KspError::Usage(format!(
                "could not establish the expected ACL on {}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn validate_root(path: &Path, owner_uid: u32, peer_subject: &str) -> Result<(), KspError> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
    if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != owner_uid {
        return Err(KspError::Usage(format!(
            "exchange root {} is not a {owner_uid}-owned directory",
            path.display()
        )));
    }
    if meta.mode() & 0o777 != 0o700 {
        return Err(KspError::Usage(format!(
            "exchange root {} has mode {:o}, expected 0700",
            path.display(),
            meta.mode() & 0o777
        )));
    }
    if !keyspout_store::acl_is_exact(path, peer_subject, &["list", "search"], true)? {
        return Err(KspError::Usage(format!(
            "exchange root {} does not carry the expected peer ACL",
            path.display()
        )));
    }
    Ok(())
}

fn validate_dir(path: &Path, owner_uid: u32, peer_subject: &str) -> Result<(), KspError> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(KspError::Usage(format!(
            "exchange path {} is not a regular directory",
            path.display()
        )));
    }
    if meta.uid() != owner_uid || meta.mode() & 0o777 != 0o700 {
        return Err(KspError::Usage(format!(
            "exchange directory {} has unexpected owner or mode",
            path.display()
        )));
    }
    if !keyspout_store::acl_is_exact(path, peer_subject, &["list", "search"], true)? {
        return Err(KspError::Usage(format!(
            "exchange directory {} does not carry the expected peer ACL",
            path.display()
        )));
    }
    Ok(())
}

fn read_owned_file(
    path: &Path,
    owner_uid: u32,
    peer_subject: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, KspError> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(KspError::Usage(format!(
            "exchange file {} is not a regular file",
            path.display()
        )));
    }
    if meta.uid() != owner_uid {
        return Err(KspError::Usage(format!(
            "exchange file {} has owner UID {}, expected {}",
            path.display(),
            meta.uid(),
            owner_uid
        )));
    }
    if meta.mode() & 0o777 != 0o600 {
        return Err(KspError::Usage(format!(
            "exchange file {} has mode {:o}, expected 0600",
            path.display(),
            meta.mode() & 0o777
        )));
    }
    if !keyspout_store::acl_is_exact(path, peer_subject, &["read"], true)? {
        return Err(KspError::Usage(format!(
            "exchange file {} does not carry the expected peer read ACL",
            path.display()
        )));
    }
    if meta.len() as usize > max_bytes {
        return Err(KspError::Usage(format!(
            "exchange file {} exceeds the size limit",
            path.display()
        )));
    }
    let mut options = fs::OpenOptions::new();
    options.read(true).custom_flags(libc::O_NOFOLLOW);
    let file = options
        .open(path)
        .map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
    let mut bytes = Vec::new();
    use std::io::Read;
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
    if bytes.len() > max_bytes {
        return Err(KspError::Usage(format!(
            "exchange file {} exceeds the size limit",
            path.display()
        )));
    }
    Ok(bytes)
}

fn write_file_with_acl(
    path: &Path,
    bytes: &[u8],
    owner_uid: u32,
    peer_subject: &str,
) -> Result<(), KspError> {
    if protected::current_uid() != owner_uid {
        return Err(KspError::Usage(
            "this account cannot write that exchange file".into(),
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| KspError::Usage("exchange file has no parent".into()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| KspError::Usage("exchange file has an invalid name".into()))?;
    let counter = EXCHANGE_TMP.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.tmp.{}.{}", std::process::id(), counter));
    let result = (|| -> Result<(), KspError> {
        {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)
                .map_err(|e| KspError::Io(format!("{}: {e}", tmp.display())))?;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| KspError::Io(format!("{}: {e}", tmp.display())))?;
            file.write_all(bytes)
                .map_err(|e| KspError::Io(format!("{}: {e}", tmp.display())))?;
            file.sync_all()
                .map_err(|e| KspError::Io(format!("{}: {e}", tmp.display())))?;
        }
        keyspout_store::grant_acl(peer_subject, "read", &tmp)?;
        let meta = fs::symlink_metadata(&tmp)
            .map_err(|e| KspError::Io(format!("{}: {e}", tmp.display())))?;
        if meta.uid() != owner_uid
            || meta.mode() & 0o777 != 0o600
            || !keyspout_store::acl_is_exact(&tmp, peer_subject, &["read"], true)?
        {
            return Err(KspError::Usage(
                "the temporary exchange file did not carry the expected mode or ACL".into(),
            ));
        }
        fs::rename(&tmp, path).map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
        let dir = fs::File::open(parent)
            .map_err(|e| KspError::Io(format!("{}: {e}", parent.display())))?;
        dir.sync_all()
            .map_err(|e| KspError::Io(format!("{}: {e}", parent.display())))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "ksp-exchange-test-{}-{}-{}",
            label,
            std::process::id(),
            EXCHANGE_TMP.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        fs::canonicalize(&path).unwrap()
    }

    #[test]
    fn names_and_ids_are_validated_before_any_path_is_built() {
        let ex = Exchange {
            requests_root: PathBuf::from("/tmp/req"),
            responses_root: PathBuf::from("/tmp/resp"),
            keyspout_account: "keyspout".into(),
            keyspout_uid: 1,
            operator_account: "operator".into(),
            operator_uid: 2,
        };
        assert!(ex.request_path("../x", &"a".repeat(32)).is_err());
        assert!(ex.request_path("agent", "../x").is_err());
        assert!(ex.response_dir("agent", "short").is_err());
        assert!(ex.request_path("agent", &"A".repeat(32)).is_err());
    }

    #[test]
    fn exchange_round_trip_enforces_owner_modes_and_acl() {
        if std::env::consts::OS != "macos" {
            return;
        }
        let base = temp_dir("roundtrip");
        let uid = protected::current_uid();
        let account = std::env::var("USER").expect("USER for the ACL subject");
        let ex = Exchange {
            requests_root: base.join("requests"),
            responses_root: base.join("responses"),
            keyspout_account: account.clone(),
            keyspout_uid: uid,
            operator_account: account.clone(),
            operator_uid: uid,
        };
        // Both roles share the current UID in this unit test, which passes
        // the explicit owner-UID checks the same way the real accounts do.
        let agent = "build";
        let request_id = "0123456789abcdef0123456789abcdef";
        ex.write_request_file(agent, &format!("{request_id}.json"), b"{}")
            .unwrap();
        assert_eq!(ex.request_agents().unwrap(), vec![agent]);
        assert!(ex.read_enrollment_request(agent).unwrap().is_none());
        ex.write_enrollment_request(agent, b"{}").unwrap();
        assert_eq!(
            ex.read_enrollment_request(agent).unwrap(),
            Some(b"{}".to_vec())
        );
        let listed = ex.list_request_entries().unwrap();
        assert_eq!(listed, vec![(agent.to_string(), request_id.to_string())]);
        let bytes = ex
            .read_request_file(agent, &format!("{request_id}.json"))
            .unwrap();
        assert_eq!(bytes, b"{}");
        let path = ex.request_path(agent, request_id).unwrap();
        let meta = fs::symlink_metadata(&path).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        assert!(keyspout_store::acl_is_exact(&path, &account, &["read"], true).unwrap());
        let dir = ex.requests_agent_dir(agent).unwrap();
        let meta = fs::symlink_metadata(&dir).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o700);
        assert!(keyspout_store::acl_is_exact(&dir, &account, &["list", "search"], true).unwrap());

        ex.write_token_file(agent, request_id, b"token").unwrap();
        let token = ex
            .read_response_file(agent, request_id, "token.ksp")
            .unwrap()
            .unwrap();
        assert_eq!(token, b"token");
        assert!(
            ex.read_response_file(agent, request_id, "decision.json")
                .unwrap()
                .is_none()
        );
        let response_file = ex.token_path(agent, request_id).unwrap();
        assert!(keyspout_store::acl_is_exact(&response_file, &account, &["read"], true).unwrap());

        // A changed mode or unexpected ACL is refused on read.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            ex.read_request_file(agent, &format!("{request_id}.json"))
                .is_err()
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        // A symlink at the target is refused before writing.
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("/tmp/elsewhere", &path).unwrap();
        assert!(
            ex.write_request_file(agent, &format!("{request_id}.json"), b"{}")
                .is_err()
        );
        let _ = fs::remove_dir_all(&base);
    }
}
