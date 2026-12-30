//! `ksp sweep`, `ksp share`, `ksp revoke` and `ksp run`.
//!
//! A share refuses unless a sweep proof exists and is younger than twice the
//! declared interval. The proof is written by `sweep`, which removes expired
//! token files under the store's `shares/` directory. A token outside that
//! directory is not swept; `run` still refuses it at its expiry.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use keyspout_core::agent::parse_public;
use keyspout_core::record::{Bound, open_record};
use keyspout_core::token::{Token, TokenError, open_token, seal_token, verify_token_header_self};
use keyspout_store::{Store, SweepProof, write_private};

use crate::ops::{self, KspError, now};

/// Build the metadata view of one token file. Only header fields, the
/// sidecar use count and the path are returned; the sealed value is never
/// read or opened.
fn token_metadata(
    path: &Path,
    now_secs: u64,
    agents: &[(String, String)],
) -> Result<serde_json::Value, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("not a regular token file".into());
    }
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let token: Token = serde_json::from_str(&text).map_err(|e| format!("not a token: {e}"))?;
    let header = verify_token_header_self(&token).map_err(|e| e.to_string())?;
    let remaining = fs::read_to_string(uses_path(path))
        .ok()
        .and_then(|t| t.trim().parse::<u32>().ok())
        .unwrap_or(header.uses);
    let agent = agents
        .iter()
        .find(|(_, public)| public == &header.recipient)
        .map(|(name, _)| name.clone());
    let expired = now_secs >= header.expires_at;
    let status = if expired {
        "expired"
    } else if remaining == 0 {
        "spent"
    } else {
        "active"
    };
    Ok(serde_json::json!({
        "path": path.display().to_string(),
        "ephemeral": token.ephemeral,
        "stem": path.file_stem().and_then(|stem| stem.to_str()),
        "name": header.name,
        "agent": agent,
        "issuer": header.issuer,
        "recipient": header.recipient,
        "expires_at": header.expires_at,
        "uses": header.uses,
        "remaining_uses": remaining,
        "expired": expired,
        "status": status,
        "valid": true,
    }))
}

/// `ksp token list`: metadata for the token files in the store's share
/// directory. Never reads a sealed value and needs no vault password.
pub fn list_tokens(store: &Store, json: bool) -> Result<i32, KspError> {
    let agents: Vec<(String, String)> = store
        .list_agents()?
        .into_iter()
        .map(|a| (a.name, a.public))
        .collect();
    let now_secs = now();
    let mut paths = Vec::new();
    let dir = store.shares_dir();
    if dir.is_dir() {
        for entry in fs::read_dir(&dir).map_err(|e| KspError::Io(e.to_string()))? {
            let entry = entry.map_err(|e| KspError::Io(e.to_string()))?;
            let path = entry.path();
            if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e == "ksp")
            {
                paths.push(path);
            }
        }
    }
    paths.sort();
    let mut tokens = Vec::new();
    for path in paths {
        match token_metadata(&path, now_secs, &agents) {
            Ok(meta) => tokens.push(meta),
            Err(error) => tokens.push(serde_json::json!({
                "path": path.display().to_string(),
                "valid": false,
                "status": "invalid",
                "error": error,
            })),
        }
    }
    if json {
        ops::emit(true, serde_json::json!({"ok": true, "tokens": tokens}));
    } else if tokens.is_empty() {
        println!("No tokens in {}.", dir.display());
    } else {
        println!(
            "{:<28} {:<16} {:<8} {:>5}  STEM  PATH",
            "NAME", "AGENT", "STATUS", "USES"
        );
        for token in &tokens {
            if token["valid"].as_bool() == Some(true) {
                println!(
                    "{:<28} {:<16} {:<8} {:>5}  {}  {}",
                    token["name"].as_str().unwrap_or(""),
                    token["agent"].as_str().unwrap_or("(unknown)"),
                    token["status"].as_str().unwrap_or(""),
                    token["remaining_uses"].as_u64().unwrap_or(0),
                    token["stem"].as_str().unwrap_or(""),
                    token["path"].as_str().unwrap_or("")
                );
            } else {
                println!(
                    "{:<28} {:<16} {:<8} {:>5}  -  {}",
                    "(invalid)",
                    "",
                    "invalid",
                    0,
                    token["path"].as_str().unwrap_or("")
                );
            }
        }
    }
    Ok(0)
}

/// `ksp token inspect PATH`: metadata for one token file.
pub fn inspect_token(store: &Store, path: &Path, json: bool) -> Result<i32, KspError> {
    // Explicit paths bypass name lookup. A local file must never silently
    // shadow a different share with the same stem.
    let candidate = store.shares_dir().join(path).with_added_extension("ksp");
    let named = store.shares_dir().join(path);
    let path = if path.file_name() == Some(path.as_os_str()) {
        let mut matches = Vec::new();
        for entry in [path, named.as_path(), candidate.as_path()] {
            if entry
                .try_exists()
                .map_err(|e| KspError::Io(e.to_string()))?
                && (entry == path || entry.extension().is_some_and(|ext| ext == "ksp"))
                && !matches.contains(&entry)
            {
                matches.push(entry);
            }
        }
        match matches.as_slice() {
            [] => path,
            [only] => *only,
            _ => {
                return Err(KspError::Usage(
                    "ambiguous token name, give an explicit path".into(),
                ));
            }
        }
    } else {
        path
    };
    let agents: Vec<(String, String)> = store
        .list_agents()?
        .into_iter()
        .map(|a| (a.name, a.public))
        .collect();
    let meta = token_metadata(path, now(), &agents)
        .map_err(|e| KspError::Usage(format!("could not inspect {}: {e}", path.display())))?;
    if json {
        ops::emit(true, serde_json::json!({"ok": true, "token": meta}));
    } else {
        println!("Token:  {}", path.display());
        println!("Name:   {}", meta["name"].as_str().unwrap_or(""));
        println!("Agent:  {}", meta["agent"].as_str().unwrap_or("(unknown)"));
        println!("Status: {}", meta["status"].as_str().unwrap_or(""));
        println!(
            "Uses:   {} of {} left",
            meta["remaining_uses"].as_u64().unwrap_or(0),
            meta["uses"].as_u64().unwrap_or(0)
        );
        println!(
            "Expires at: {} (unix seconds)",
            meta["expires_at"].as_u64().unwrap_or(0)
        );
    }
    Ok(0)
}

/// Remove expired token files from the store's share directory and write the
/// proof. Returns what was removed, as paths only.
pub fn sweep(store: &Store, now_secs: u64) -> Result<SweepProof, KspError> {
    let schedule = store.read_schedule()?.ok_or_else(|| {
        KspError::Usage("no sweep schedule is armed; run `ksp setup` first".into())
    })?;
    let mut removed = Vec::new();
    let shares = store.shares_dir();
    if shares.is_dir() {
        for entry in fs::read_dir(&shares).map_err(|e| KspError::Io(e.to_string()))? {
            let entry = entry.map_err(|e| KspError::Io(e.to_string()))?;
            let path = entry.path();
            let is_token = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e == "ksp")
                .unwrap_or(false);
            if !is_token {
                continue;
            }
            let expired = fs::read_to_string(&path)
                .ok()
                .and_then(|t| serde_json::from_str::<Token>(&t).ok())
                .map(|t| now_secs >= t.header.expires_at)
                .unwrap_or(true);
            if expired {
                let _ = fs::remove_file(&path);
                let uses = uses_path(&path);
                let _ = fs::remove_file(&uses);
                removed.push(path.display().to_string());
            }
        }
    }
    let proof = SweepProof {
        interval_secs: schedule.interval_secs,
        ran_at: now_secs,
        removed,
    };
    store.write_proof(&proof)?;
    Ok(proof)
}

/// Sidecar that holds how many uses remain for a token file.
pub fn uses_path(token: &Path) -> PathBuf {
    let mut os = token.as_os_str().to_os_string();
    os.push(".uses");
    PathBuf::from(os)
}

/// Parse a duration like `30m`, `1h`, `90s`, or `2d`.
pub fn parse_duration(text: &str) -> Result<u64, KspError> {
    let (num, unit) = text.split_at(text.len().saturating_sub(1));
    let n: u64 = num.parse().map_err(|_| {
        KspError::Usage(format!(
            "'{text}' is not a duration: use 90s, 30m, 1h or 2d"
        ))
    })?;
    let mult = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => {
            return Err(KspError::Usage(format!(
                "'{text}' is not a duration: end it in s, m, h or d"
            )));
        }
    };
    n.checked_mul(mult)
        .filter(|d| *d > 0)
        .ok_or_else(|| KspError::Usage("a share needs a duration greater than zero".into()))
}

/// Share the latest version of `name` with one agent for a duration.
#[allow(clippy::too_many_arguments)]
pub fn share(
    store: &Store,
    name: &str,
    agent_name: &str,
    duration_secs: u64,
    uses: u32,
    out: Option<PathBuf>,
    json: bool,
) -> Result<i32, KspError> {
    let now_secs = now();
    let interval = store.admitted_interval(now_secs)?;
    let password = ops::password()?;
    let vault = ops::unlock(store, &password)?;

    let id = crate::names::id(store, &vault, name)?
        .ok_or_else(|| KspError::Store(keyspout_store::StoreError::NoSecret(name.to_string())))?;
    let record = store.read_latest(crate::names::SCOPE, &id)?;
    let bound = Bound {
        vault_id: &vault.id,
        scope: crate::names::SCOPE,
        name,
        version: record.version,
    };
    let value = open_record(&vault.key, &bound, &record)
        .map_err(|_| KspError::Format(format!("the record '{name}' could not be opened")))?;

    let agent_file = store.read_agent_file(agent_name)?;
    let recipient =
        parse_public(&agent_file.public).map_err(|e| KspError::Format(e.to_string()))?;

    let expires_at = now_secs.saturating_add(duration_secs);
    let token = seal_token(
        "owner", name, &value, &recipient, expires_at, uses, &vault.key,
    )
    .map_err(|e| KspError::Format(e.to_string()))?;
    let token_path = match out {
        Some(p) => p,
        None => store.shares_dir().join(format!("{name}-{agent_name}.ksp")),
    };
    let bytes = serde_json::to_vec_pretty(&token).map_err(|e| KspError::Format(e.to_string()))?;
    write_private(&token_path, &bytes)?;
    // A new share starts its own use count.
    let _ = fs::remove_file(uses_path(&token_path));

    if json {
        ops::emit(
            true,
            serde_json::json!({
                "ok": true,
                "token": token_path,
                "name": name,
                "agent": agent_name,
                "expires_at": expires_at,
                "uses": uses,
                "sweep_interval_secs": interval,
            }),
        );
    } else {
        println!("Shared '{name}' with agent '{agent_name}'.");
        println!("Token: {}", token_path.display());
        println!("Expires: {duration_secs}s from now; uses: {uses}.");
        println!(
            "The agent runs it with: ksp run --token {}",
            token_path.display()
        );
    }
    Ok(0)
}

/// Revoke a token file: remove it and its use counter.
pub fn revoke(path: &Path, expected: Option<&str>, json: bool) -> Result<i32, KspError> {
    if !path.is_file() {
        return Err(KspError::Usage(format!("no token at {}", path.display())));
    }
    let metadata = token_metadata(path, now(), &[]).map_err(KspError::Usage)?;
    if expected.is_some_and(|id| metadata["ephemeral"].as_str() != Some(id)) {
        return Err(KspError::Usage(
            "token changed, review the new share before revoking".into(),
        ));
    }
    fs::remove_file(path).map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
    let _ = fs::remove_file(uses_path(path));
    if json {
        ops::emit(true, serde_json::json!({"ok": true, "revoked": path}));
    } else {
        println!("Revoked {}", path.display());
    }
    Ok(0)
}

/// Run a child with the secret from a token in its environment.
pub fn run(
    store: &Store,
    token_path: &Path,
    agent_name: Option<&str>,
    command: &[String],
) -> Result<i32, KspError> {
    if command.is_empty() {
        return Err(KspError::Usage(
            "nothing to run: put the command after `--`, for example `ksp run --token t.ksp -- env`"
                .into(),
        ));
    }
    let text = fs::read_to_string(token_path)
        .map_err(|e| KspError::Usage(format!("could not read {}: {e}", token_path.display())))?;
    let token: Token = serde_json::from_str(&text).map_err(|e| KspError::Format(e.to_string()))?;

    let agent = match agent_name {
        Some(n) => store
            .read_agent_file(n)?
            .open()
            .map_err(|e| KspError::Format(e.to_string()))?,
        None => find_recipient_agent(store, &token.header.recipient)?,
    };

    let (header, value) = open_token(&token, &agent, now()).map_err(|e| match e {
        TokenError::Expired => KspError::Usage("the token has expired".into()),
        TokenError::WrongAgent => KspError::Usage(
            "this agent cannot open the token: it is addressed to another key".into(),
        ),
        TokenError::UsedUp => KspError::Usage("the token has no uses left".into()),
        other => KspError::Format(other.to_string()),
    })?;

    // Spend one use. The counter lives beside the token; a missing counter
    // means the header's full count is still available.
    let counter = uses_path(token_path);
    let remaining: u32 = match fs::read_to_string(&counter) {
        Ok(t) => t.trim().parse().unwrap_or(0),
        Err(_) => header.uses,
    };
    if remaining == 0 {
        return Err(KspError::Usage("the token has no uses left".into()));
    }
    let next = remaining - 1;
    if next == 0 {
        let _ = fs::remove_file(token_path);
        let _ = fs::remove_file(&counter);
    } else {
        write_private(&counter, next.to_string().as_bytes())?;
    }

    let value_text = String::from_utf8(value).map_err(|_| {
        KspError::Format("the shared value is not text and cannot be an env var".into())
    })?;
    let status = Command::new(&command[0])
        .args(&command[1..])
        .env(&header.name, &value_text)
        .status()
        .map_err(|e| KspError::Io(format!("could not run {}: {e}", command[0])))?;
    Ok(status.code().unwrap_or(1))
}

/// Find the agent whose public key is the token's recipient.
fn find_recipient_agent(
    store: &Store,
    recipient_b64: &str,
) -> Result<keyspout_core::agent::Agent, KspError> {
    for info in store.list_agents()? {
        if info.public == recipient_b64 {
            return store
                .read_agent_file(&info.name)?
                .open()
                .map_err(|e| KspError::Format(e.to_string()));
        }
    }
    Err(KspError::Usage(
        "no agent on this machine matches the token's recipient; add it with `ksp agent add`"
            .into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::parse_duration;

    #[test]
    fn durations_parse_units() {
        assert_eq!(parse_duration("90s").unwrap(), 90);
        assert_eq!(parse_duration("2m").unwrap(), 120);
        assert_eq!(parse_duration("1h").unwrap(), 3600);
        assert_eq!(parse_duration("2d").unwrap(), 172800);
        assert!(parse_duration("5").is_err());
        assert!(parse_duration("0s").is_err());
    }
}
