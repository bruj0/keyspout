//! Secrets: write a version, read the latest, list, remove, and import from a
//! .env file or an unlocked Bitwarden vault.
//!
//! Names are resolved through the sealed name index (`names.rs`); the record
//! itself lives under a random opaque directory id.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use keyspout_core::record::{Bound, open_record, seal_record};
use keyspout_core::vault::Vault;
use keyspout_store::{SecretInfo, Store, StoreError, valid_secret_name};

use crate::names::{self, SCOPE};
use crate::ops::{self, KspError};

/// Seal and store a new version of `name`, returning its version number.
///
/// The caller has already unlocked the vault. A byte-identical value is not
/// re-stored: the existing version is returned instead.
pub fn put_secret(
    store: &Store,
    vault: &Vault,
    name: &str,
    value: &str,
    source: Option<&str>,
    now: u64,
) -> Result<u32, KspError> {
    if !valid_secret_name(name) {
        return Err(KspError::Usage(
            "invalid secret name: use letters, digits, '_', '-' or '.'".into(),
        ));
    }
    let (id, _index) = names::id_or_insert(store, vault, name)?;
    if let Ok(versions) = store.versions(SCOPE, &id)
        && let Some(&latest) = versions.last()
    {
        let record = store.read_version(SCOPE, &id, latest)?;
        let bound = Bound {
            vault_id: &vault.id,
            scope: SCOPE,
            name,
            version: latest,
        };
        if let Ok(existing) = open_record(&vault.key, &bound, &record)
            && existing == value.as_bytes()
        {
            return Ok(latest);
        }
    }
    let version = store.next_version(SCOPE, &id)?;
    let bound = Bound {
        vault_id: &vault.id,
        scope: SCOPE,
        name,
        version,
    };
    let record = seal_record(&vault.key, &bound, value.as_bytes(), now)
        .map_err(|e| KspError::Format(e.to_string()))?;
    store.write_version(SCOPE, &id, &record)?;
    if let Some(src) = source {
        store.set_source(SCOPE, &id, src)?;
    }
    Ok(version)
}

/// Read the latest value of `name`.
pub fn read_secret(store: &Store, vault: &Vault, name: &str) -> Result<String, KspError> {
    let id = names::id(store, vault, name)?
        .ok_or_else(|| KspError::Store(StoreError::NoSecret(name.to_string())))?;
    let record = store.read_latest(SCOPE, &id)?;
    let bound = Bound {
        vault_id: &vault.id,
        scope: SCOPE,
        name,
        version: record.version,
    };
    let value = open_record(&vault.key, &bound, &record)
        .map_err(|_| KspError::Format(format!("the record '{name}' could not be opened")))?;
    String::from_utf8(value)
        .map_err(|_| KspError::Format(format!("the value of '{name}' is not text")))
}

/// Every secret in the personal scope, with its latest version and source.
pub fn list_secrets(store: &Store, vault: &Vault) -> Result<Vec<SecretInfo>, KspError> {
    let index = names::load(store, vault)?;
    let mut out = Vec::new();
    for (name, id) in index {
        let versions = store.versions(SCOPE, &id)?;
        let Some(&latest_version) = versions.last() else {
            continue;
        };
        let latest = store.read_version(SCOPE, &id, latest_version)?;
        out.push(SecretInfo {
            scope: SCOPE.to_string(),
            name,
            latest_version,
            versions: versions.len() as u32,
            created_at: latest.created_at,
            source: store.source_of(SCOPE, &id)?,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Remove every version of `name` and drop it from the name index.
pub fn remove_secret(store: &Store, vault: &Vault, name: &str) -> Result<u32, KspError> {
    let id = names::id(store, vault, name)?
        .ok_or_else(|| KspError::Store(StoreError::NoSecret(name.to_string())))?;
    let count = store.remove_records(SCOPE, &id)?;
    names::remove(store, vault, name)?;
    let _ = store.remove_source(SCOPE, &id);
    Ok(count)
}

/// Parse a .env file into an ordered map of name to value.
///
/// Accepted lines: blank, `#` comments, optional `export ` prefix,
/// `NAME=value`, and a value wrapped in matching single or double quotes.
/// Anything else is refused with its line number, so an unsupported construct
/// does not silently drop a secret.
pub fn parse_env(text: &str) -> Result<BTreeMap<String, String>, KspError> {
    let mut out = BTreeMap::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((name, value)) = line.split_once('=') else {
            return Err(KspError::Usage(format!(
                "line {}: expected NAME=value",
                i + 1
            )));
        };
        let name = name.trim();
        if !valid_secret_name(name) {
            return Err(KspError::Usage(format!(
                "line {}: invalid secret name",
                i + 1
            )));
        }
        let value = value.trim();
        let value = if value.len() >= 2
            && ((value.starts_with('"') && value.ends_with('"'))
                || (value.starts_with('\'') && value.ends_with('\'')))
        {
            &value[1..value.len() - 1]
        } else {
            value
        };
        out.insert(name.to_string(), value.to_string());
    }
    Ok(out)
}

/// Read `.env` text from a path or from stdin, rejecting both or neither.
fn read_env_source(file: Option<&Path>, stdin: bool) -> Result<(String, String), KspError> {
    if stdin && file.is_some() {
        return Err(KspError::Usage(
            "give either a .env path or --stdin, not both".into(),
        ));
    }
    if stdin {
        let mut text = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)
            .map_err(|e| KspError::Usage(format!("could not read .env bytes from stdin: {e}")))?;
        return Ok((text, "env:stdin".to_string()));
    }
    let path = file.ok_or_else(|| {
        KspError::Usage("give a .env file: ksp import ./path/to/.env (or --stdin)".into())
    })?;
    let text = fs::read_to_string(path)
        .map_err(|e| KspError::Usage(format!("could not read {}: {e}", path.display())))?;
    let source = format!(
        "env:{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file")
    );
    Ok((text, source))
}

/// `ksp import --preview`: parse a `.env` source and report the names it
/// would write, without touching the vault or asking for a password.
pub fn preview(
    file: Option<&Path>,
    stdin: bool,
    from: Option<&str>,
    json: bool,
) -> Result<i32, KspError> {
    if let Some(kind) = from {
        return Err(KspError::Usage(format!(
            "preview supports a .env file or --stdin only; '{kind}' is not previewed"
        )));
    }
    let (text, source) = read_env_source(file, stdin)?;
    let entries = parse_env(&text)?;
    let names: Vec<&String> = entries.keys().collect();
    if json {
        ops::emit(
            true,
            serde_json::json!({
                "ok": true,
                "preview": true,
                "source": source,
                "count": names.len(),
                "names": names,
            }),
        );
    } else if names.is_empty() {
        println!("No names found in {source}.");
    } else {
        println!("Would import {} name(s) from {source}:", names.len());
        for name in names {
            println!("{name}");
        }
    }
    Ok(0)
}

/// `ksp import`: read a .env file or an unlocked Bitwarden vault.
pub fn run(
    store: &Store,
    file: Option<&Path>,
    from: Option<&str>,
    stdin: bool,
    reviewed: bool,
    json: bool,
) -> Result<i32, KspError> {
    if let Some(kind) = from {
        if kind == "bitwarden" {
            return import_bitwarden(store, json, None, false);
        }
        return Err(KspError::Usage(format!(
            "unknown import source '{kind}': use a .env file path (or --from bitwarden)"
        )));
    }
    let (text, source) = read_env_source(file, stdin)?;
    import_entries(store, reviewed_entries(&text, reviewed)?, &source, json)
}

/// Compare the reviewed names before any write and use the same parsed values.
fn reviewed_entries(
    text: &str,
    reviewed: bool,
) -> Result<std::collections::BTreeMap<String, String>, KspError> {
    let entries = parse_env(text)?;
    if reviewed {
        let expected: Vec<String> = serde_json::from_reader(std::io::stdin().lock())
            .map_err(|_| KspError::Usage("invalid review, preview the file again".into()))?;
        if !entries.keys().eq(expected.iter()) {
            return Err(KspError::Usage(
                "names changed, preview the file again".into(),
            ));
        }
    }
    Ok(entries)
}

/// Protected-mode import. A `.env` may be passed by file or as bytes on
/// stdin; Bitwarden requires a pre-verified absolute `bw` executable and the
/// child environment carries only `BW_SESSION` plus basic system values.
pub fn run_protected(
    store: &Store,
    file: Option<&Path>,
    from: Option<&str>,
    json: bool,
    bw_program: Option<&Path>,
    reviewed: bool,
) -> Result<i32, KspError> {
    if let Some(kind) = from {
        if kind == "bitwarden" {
            let program = bw_program.ok_or_else(|| {
                KspError::Usage(
                    "Protected Bitwarden import needs a verified Keyspout-controlled bw executable that the Operator cannot modify"
                        .into(),
                )
            })?;
            return import_bitwarden(store, json, Some(program), true);
        }
        return Err(KspError::Usage(format!(
            "unknown import source '{kind}': use a .env file path or stdin (or --from bitwarden)"
        )));
    }
    let (text, source) = match file {
        Some(path) => {
            let text = fs::read_to_string(path)
                .map_err(|e| KspError::Usage(format!("could not read {}: {e}", path.display())))?;
            (
                text,
                format!(
                    "env:{}",
                    path.file_name().and_then(|n| n.to_str()).unwrap_or("file")
                ),
            )
        }
        None => {
            let mut text = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut text).map_err(|e| {
                KspError::Usage(format!("could not read .env bytes from stdin: {e}"))
            })?;
            (text, "env:stdin".to_string())
        }
    };
    import_entries(store, reviewed_entries(&text, reviewed)?, &source, json)
}

fn import_entries(
    store: &Store,
    entries: std::collections::BTreeMap<String, String>,
    source: &str,
    json: bool,
) -> Result<i32, KspError> {
    let password = ops::password()?;
    let vault = ops::unlock(store, &password)?;
    let source = source.to_string();
    let now = ops::now();
    let mut imported = 0usize;
    let mut unchanged = 0usize;
    let mut names = Vec::new();
    for (name, value) in &entries {
        let previous = previous_version(store, &vault, name)?;
        let version = put_secret(store, &vault, name, value, Some(&source), now)?;
        match previous {
            Some(prev) if prev == version => unchanged += 1,
            _ => imported += 1,
        }
        names.push(name.clone());
    }
    if json {
        ops::emit(
            true,
            serde_json::json!({
                "ok": true,
                "source": source,
                "imported": imported,
                "unchanged": unchanged,
                "names": names,
            }),
        );
    } else {
        println!(
            "Imported {} of {} name(s) from {}; {} unchanged.",
            imported,
            entries.len(),
            source,
            unchanged
        );
    }
    Ok(0)
}

/// The latest version number a name already has, or None when it is new.
fn previous_version(store: &Store, vault: &Vault, name: &str) -> Result<Option<u32>, KspError> {
    let Some(id) = names::id(store, vault, name)? else {
        return Ok(None);
    };
    Ok(store.versions(SCOPE, &id)?.into_iter().max())
}

/// Run `bw` with the unlocked session in the environment (never in argv).
/// In Protected mode the program is an absolute pre-verified path and the
/// child receives a cleared environment carrying only BW_SESSION plus basic
/// system values, never KSP_PASSPHRASE or other service credentials.
fn run_bw(
    session: &str,
    args: &[&str],
    program: Option<&Path>,
    restricted: bool,
) -> Result<String, KspError> {
    let mut command = match program {
        Some(path) => Command::new(path),
        None => Command::new("bw"),
    };
    command.args(args).stdin(Stdio::null());
    if restricted {
        command.env_clear();
        command.env("BW_SESSION", session);
        if let Some(home) = std::env::var_os("HOME") {
            command.env("HOME", home);
        }
        command.env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
    } else {
        command.env("BW_SESSION", session);
    }
    let output = command.output().map_err(|e| {
        KspError::Usage(format!(
            "could not run `bw`: {e}; install the Bitwarden CLI first"
        ))
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let line = stderr
            .trim()
            .lines()
            .last()
            .unwrap_or("no message")
            .to_string();
        return Err(KspError::Usage(format!(
            "`bw {}` failed: {line}",
            args.join(" ")
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

/// Turn a Bitwarden item name into a valid Keyspout secret name.
fn sanitize_item_name(raw: &str, id: &str) -> String {
    let mut out = String::new();
    let mut last_underscore = false;
    for c in raw.chars() {
        let c = if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
            c
        } else {
            '_'
        };
        if c == '_' {
            if last_underscore {
                continue;
            }
            last_underscore = true;
        } else {
            last_underscore = false;
        }
        out.push(c);
    }
    let trimmed = out.trim_matches('_').to_string();
    let mut name = if trimmed.is_empty() {
        format!("bitwarden_{}", id.chars().take(8).collect::<String>())
    } else {
        trimmed
    };
    if name.len() > 120 {
        name.truncate(120);
    }
    name
}

/// `ksp import --from bitwarden`: read `login.password` of every item that
/// has one. `bw list items --raw` already carries the password, so the list
/// is read once and `bw get item <id>` is a fallback for an item whose login
/// has no password field. The session comes from `BW_SESSION`.
fn import_bitwarden(
    store: &Store,
    json: bool,
    program: Option<&Path>,
    restricted: bool,
) -> Result<i32, KspError> {
    let session = std::env::var("BW_SESSION")
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            KspError::Usage(
                "Bitwarden needs an unlocked session: run `bw unlock --raw` and put its value \
                 in BW_SESSION for this command"
                    .into(),
            )
        })?;

    // The list is a JSON array; anything else is a shape mismatch and refused.
    let list_text = run_bw(&session, &["list", "items", "--raw"], program, restricted)?;
    let list: serde_json::Value = serde_json::from_str(&list_text)
        .map_err(|_| KspError::Format("`bw list items --raw` did not return JSON".into()))?;
    let items = list.as_array().ok_or_else(|| {
        KspError::Format("`bw list items --raw` returned a JSON value that is not an array".into())
    })?;
    let ids: Vec<(String, Option<String>)> = items
        .iter()
        .filter_map(|item| {
            item.get("id").and_then(|v| v.as_str()).map(|id| {
                (
                    String::from(id),
                    item.get("name").and_then(|n| n.as_str()).map(String::from),
                )
            })
        })
        .collect();

    let password = ops::password()?;
    let vault = ops::unlock(store, &password)?;
    let now = ops::now();
    // The real bw list carries login.password. If any item has one, a missing
    // field means that item has no password; only a list with no passwords at
    // all (a redacting CLI) pays for the per-item get fallback.
    let list_has_passwords = items.iter().any(|item| {
        item.get("login")
            .and_then(|l| l.get("password"))
            .and_then(|p| p.as_str())
            .is_some_and(|p| !p.is_empty())
    });
    let mut imported = 0usize;
    let mut unchanged = 0usize;
    let mut skipped = 0usize;
    let mut names_out = Vec::new();
    let mut used: BTreeMap<String, usize> = BTreeMap::new();

    for (id, listed_name) in &ids {
        let item = items
            .iter()
            .find(|i| i.get("id").and_then(|v| v.as_str()) == Some(id.as_str()));
        let listed_login = item.and_then(|i| i.get("login"));
        let value_owned: Option<String> = if !list_has_passwords
            && listed_login.is_some_and(|l| l.is_object() && l.get("password").is_none())
        {
            // A list with no passwords at all may be a redacting CLI; ask for
            // this login by id. A login without a password field in a list that
            // carries passwords elsewhere has no password.
            let item_text = run_bw(&session, &["get", "item", id], program, restricted)?;
            let fetched: serde_json::Value = serde_json::from_str(&item_text)
                .map_err(|_| KspError::Format(format!("`bw get item {id}` did not return JSON")))?;
            if !fetched.is_object() {
                return Err(KspError::Format(format!(
                    "`bw get item {id}` returned a JSON value that is not an object"
                )));
            }
            fetched
                .get("login")
                .and_then(|l| l.get("password"))
                .and_then(|p| p.as_str())
                .filter(|p| !p.is_empty())
                .map(String::from)
        } else {
            listed_login
                .and_then(|l| l.get("password"))
                .and_then(|p| p.as_str())
                .filter(|p| !p.is_empty())
                .map(String::from)
        };
        let Some(value) = value_owned else {
            skipped += 1;
            continue;
        };
        let raw_name = listed_name.as_deref().unwrap_or("");
        let base = sanitize_item_name(raw_name, id);
        let count = used.entry(base.clone()).or_insert(0);
        *count += 1;
        let name = if *count == 1 {
            base
        } else {
            format!("{base}_{}", id.chars().take(8).collect::<String>())
        };
        let source = format!("bitwarden:{id}");
        let previous = previous_version(store, &vault, &name)?;
        let version = put_secret(store, &vault, &name, &value, Some(&source), now)?;
        match previous {
            Some(prev) if prev == version => unchanged += 1,
            _ => imported += 1,
        }
        names_out.push(name);
    }

    if json {
        ops::emit(
            true,
            serde_json::json!({
                "ok": true,
                "source": "bitwarden",
                "imported": imported,
                "unchanged": unchanged,
                "skipped": skipped,
                "names": names_out,
            }),
        );
    } else {
        println!(
            "Imported {} of {} item(s) from Bitwarden; {} unchanged, {} without a login password.",
            imported,
            imported + unchanged,
            unchanged,
            skipped
        );
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::{parse_env, sanitize_item_name};

    #[test]
    fn a_dotenv_parses_comments_quotes_and_export() {
        let text = "# a comment\n\nexport DATABASE_URL=postgres://x\nAPI_KEY=\"a=b\"\nSINGLE='q'\n";
        let map = parse_env(text).unwrap();
        assert_eq!(map["DATABASE_URL"], "postgres://x");
        assert_eq!(map["API_KEY"], "a=b");
        assert_eq!(map["SINGLE"], "q");
        assert_eq!(map.len(), 3);
    }

    #[test]
    fn a_line_without_equals_is_refused() {
        assert!(parse_env("JUST_A_WORD\n").is_err());
    }

    #[test]
    fn a_bitwarden_item_name_is_made_a_valid_secret_name() {
        assert_eq!(sanitize_item_name("My App / DB!", "abcd1234"), "My_App_DB");
        assert_eq!(
            sanitize_item_name("   ", "abcd1234eeee"),
            "bitwarden_abcd1234"
        );
    }
}
