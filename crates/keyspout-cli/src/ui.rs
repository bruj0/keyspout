//! `ksp ui`: a role-scoped local HTTP service that serves one page and
//! mirrors the CLI.
//!
//! The service discovers the account's role (`Personal`, `Protected Operator`
//! or `Protected Keyspout app`) and offers only that role's page and
//! allowlisted operations. Vault operations go through `POST /api/invoke`
//! with the same command words the CLI takes; the service runs this binary
//! with `--json`, the same arguments, `stdin` for values and the vault
//! password on the inherited-descriptor channel (`password_channel`), then
//! returns the exit code, stdout, stderr and the parsed document. A refusal
//! is data, rendered verbatim.
//!
//! Every request must carry a Host header for this loopback origin; every
//! `/api` call must prove it knows the random per-run token in
//! `Authorization: Bearer` and must not come from a foreign `Origin`. No
//! cross-account endpoint exists: each account starts its own foreground
//! listener.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use keyspout_store::Store;
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use crate::config;
use crate::ops::{self, KspError};
use crate::password_channel;
use crate::platform;
use crate::protected;

const PAGE_PERSONAL: &str = include_str!("../../../web/dist/index.html");
const APP_JS: &str = include_str!("../../../web/dist/assets/app.js");
const APP_CSS: &str = include_str!("../../../web/dist/assets/app.css");
const PAGE_PROTECTED_OPERATOR: &str = include_str!("../../../web/protected-operator.html");
const PAGE_PROTECTED_KEYSPOUT: &str = include_str!("../../../web/protected-keyspout.html");
const MAX_BODY: usize = 256 * 1024;
/// Default Protected Keyspout password-cache lifetime in whole minutes.
pub const DEFAULT_CACHE_MINUTES: u64 = 15;
/// Longest configurable cache lifetime (24 hours).
pub const MAX_CACHE_MINUTES: u64 = 1440;

/// Which account-local surface this service serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiRole {
    Personal,
    ProtectedOperator,
    ProtectedKeyspout,
}

impl UiRole {
    pub fn name(self) -> &'static str {
        match self {
            UiRole::Personal => "personal",
            UiRole::ProtectedOperator => "protected-operator",
            UiRole::ProtectedKeyspout => "protected-keyspout",
        }
    }

    fn page(self) -> &'static str {
        match self {
            UiRole::Personal => PAGE_PERSONAL,
            UiRole::ProtectedOperator => PAGE_PROTECTED_OPERATOR,
            UiRole::ProtectedKeyspout => PAGE_PROTECTED_KEYSPOUT,
        }
    }
}

struct SessionPassword {
    value: Zeroizing<String>,
    /// Absolute expiry for the Protected Keyspout cache; `None` for Personal
    /// until Lock.
    expires_at: Option<u64>,
}

struct State {
    store: Store,
    role: UiRole,
    /// The cached vault password, zeroized on drop, expiry and lock.
    session: Mutex<Option<SessionPassword>>,
    desktop: bool,
    token: String,
    port: u16,
    /// The binding vault id the unlocked vault must match (Keyspout role).
    protected_vault_id: Mutex<Option<String>>,
    /// Protected Keyspout cache lifetime in minutes; `0` disables caching.
    cache_minutes: Mutex<u64>,
    /// Last approve/deny outcome for the page after a lock.
    last_decision: Mutex<Option<Value>>,
}

impl State {
    fn cache_minutes(&self) -> u64 {
        *self.cache_minutes.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Drop an expired cached password and report whether a live one exists.
    fn session_snapshot(&self) -> (bool, Option<u64>) {
        let now = ops::now();
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard
            .as_ref()
            .and_then(|session| session.expires_at)
            .is_some_and(|expires| now >= expires)
        {
            *guard = None;
        }
        match guard.as_ref() {
            Some(session) => (false, session.expires_at),
            None => (true, None),
        }
    }

    fn take_cached_password(&self) -> Option<Zeroizing<String>> {
        let now = ops::now();
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(session) = guard.as_ref() {
            if session.expires_at.is_some_and(|expires| now >= expires) {
                *guard = None;
                return None;
            }
            return Some(session.value.clone());
        }
        None
    }

    fn store_password(&self, password: &str) {
        let expires_at = match self.role {
            UiRole::ProtectedKeyspout => {
                let minutes = self.cache_minutes();
                if minutes == 0 {
                    self.clear_session();
                    return;
                }
                Some(ops::now().saturating_add(cache_lifetime_seconds(minutes)))
            }
            UiRole::Personal => None,
            UiRole::ProtectedOperator => return,
        };
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut old) = guard.take() {
            old.value.zeroize();
        }
        *guard = Some(SessionPassword {
            value: Zeroizing::new(password.to_string()),
            expires_at,
        });
    }

    fn clear_session(&self) {
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut old) = guard.take() {
            old.value.zeroize();
        }
    }

    fn session_json(&self) -> Value {
        let (locked, expires_at) = self.session_snapshot();
        let now = ops::now();
        let minutes = if self.role == UiRole::ProtectedKeyspout {
            self.cache_minutes()
        } else {
            0
        };
        let supported = self.role == UiRole::ProtectedKeyspout;
        serde_json::json!({
            "ok": true,
            "role": self.role.name(),
            "locked": locked,
            "cache": {
                "supported": supported,
                "enabled": supported && minutes > 0,
                "minutes": minutes,
                "expires_at": expires_at,
                "remaining_secs": expires_at.map(|e| e.saturating_sub(now)),
                "default_minutes": DEFAULT_CACHE_MINUTES,
                "max_minutes": MAX_CACHE_MINUTES,
            },
            "last_decision": self
                .last_decision
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        })
    }
}

fn initial_cache_minutes(store: &Store, role: UiRole) -> u64 {
    configured_cache_minutes(store, role, DEFAULT_CACHE_MINUTES)
}

fn configured_cache_minutes(store: &Store, role: UiRole, default_minutes: u64) -> u64 {
    if role != UiRole::ProtectedKeyspout {
        return 0;
    }
    config::load(store.root())
        .ok()
        .flatten()
        .and_then(|cfg| cfg.ui_cache_minutes)
        .map(|minutes| minutes.min(MAX_CACHE_MINUTES))
        .unwrap_or(default_minutes)
}

/// Lifetime in seconds. Only test builds may shorten it through the hidden
/// test variable so expiry can be exercised without waiting fifteen minutes.
fn cache_lifetime_seconds(minutes: u64) -> u64 {
    if protected::test_build()
        && let Ok(raw) = std::env::var("KSP_UI_TEST_CACHE_SECONDS")
        && let Ok(seconds) = raw.parse::<u64>()
        && seconds > 0
    {
        return seconds;
    }
    minutes.saturating_mul(60)
}

/// Serve the Personal-mode UI (the existing entry point for `ksp ui`).
pub fn run(store: &Store, port: u16, json: bool, no_browser: bool) -> Result<i32, KspError> {
    serve(
        State {
            store: store.clone(),
            role: UiRole::Personal,
            session: Mutex::new(None),
            desktop: false,
            token: String::new(),
            port,
            protected_vault_id: Mutex::new(None),
            cache_minutes: Mutex::new(0),
            last_decision: Mutex::new(None),
        },
        json,
        no_browser,
    )
}

/// Serve the Protected role's UI as the signed-in account. The Operator
/// page can reach only Operator commands; the Keyspout page only Keyspout
/// commands. The browser listener stays account-local. Desktop adapters own their transport.
pub fn run_protected(
    discovery: protected::Discovery,
    role: UiRole,
    port: u16,
    json: bool,
    no_browser: bool,
    desktop: Option<String>,
) -> Result<i32, KspError> {
    if desktop
        .as_deref()
        .is_some_and(|expected| expected != role.name())
    {
        return Err(KspError::Io("desktop account role mismatch".into()));
    }
    if desktop.is_some()
        && role == UiRole::ProtectedKeyspout
        && std::env::var("KSP_DESKTOP_BOUND_OPERATOR")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            != Some(discovery.binding.operator_uid)
    {
        return Err(KspError::Io(
            "desktop installation belongs to a different Operator".into(),
        ));
    }
    let (store, vault_id) = match role {
        UiRole::ProtectedKeyspout => {
            let store = discovery.validate_for_keyspout()?;
            (store, Some(discovery.binding.vault_id.clone()))
        }
        UiRole::ProtectedOperator => (discovery.store.clone(), None),
        UiRole::Personal => unreachable!("Personal uses run"),
    };
    let cache_minutes = if desktop.is_some() {
        configured_cache_minutes(&store, role, 0)
    } else {
        initial_cache_minutes(&store, role)
    };
    let state = State {
        store,
        role,
        session: Mutex::new(None),
        desktop: desktop.is_some(),
        token: String::new(),
        port,
        protected_vault_id: Mutex::new(vault_id),
        cache_minutes: Mutex::new(cache_minutes),
        last_decision: Mutex::new(None),
    };
    if desktop.is_some() {
        return desktop_session(&state, std::io::stdin().lock(), std::io::stdout().lock())
            .map(|_| 0)
            .map_err(|_| KspError::Io("desktop connection closed".into()));
    }
    serve(state, json, no_browser)
}

fn serve(mut state: State, json: bool, no_browser: bool) -> Result<i32, KspError> {
    let listener = TcpListener::bind(("127.0.0.1", state.port))
        .map_err(|e| KspError::Io(format!("could not listen on 127.0.0.1:{}: {e}", state.port)))?;
    let bound = listener
        .local_addr()
        .map_err(|e| KspError::Io(e.to_string()))?;
    state.port = bound.port();
    state.token = keyspout_core::crypto::random_hex(24).map_err(|e| KspError::Io(e.to_string()))?;
    let url = format!("http://127.0.0.1:{}/?t={}", bound.port(), state.token);
    if json {
        ops::emit(
            true,
            serde_json::json!({
                "ok": true,
                "url": url,
                "port": bound.port(),
                "role": state.role.name(),
            }),
        );
    } else {
        println!("Keyspout is running at {url}");
        println!("Role: {} (local service only)", state.role.name());
        println!("Press Ctrl-C to stop.");
        if !no_browser {
            open_browser(&url);
        }
    }

    let state = Arc::new(state);
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let st = Arc::clone(&state);
                // One request at a time: this is a local single-user service.
                if let Err(e) = handle(s, &st) {
                    eprintln!("ksp: request failed: {e}");
                }
            }
            Err(e) => eprintln!("ksp: accept failed: {e}"),
        }
    }
    Ok(0)
}

fn open_browser(url: &str) {
    if let Err(e) = platform::current().open_url(url) {
        eprintln!("ksp: could not open the browser: {e}");
    }
}

fn json_bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap_or_default()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn host_allowed(headers: &HashMap<String, String>, port: u16) -> bool {
    headers
        .get("host")
        .is_some_and(|h| h == &format!("127.0.0.1:{port}"))
}

fn origin_allowed(headers: &HashMap<String, String>, port: u16) -> bool {
    match headers.get("origin") {
        None => true,
        Some(origin) => origin == &format!("http://127.0.0.1:{port}"),
    }
}

fn token_allowed(headers: &HashMap<String, String>, token: &str) -> bool {
    headers
        .get("authorization")
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|t| constant_time_eq(t.as_bytes(), token.as_bytes()))
}

fn handle(mut stream: TcpStream, state: &State) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return respond_raw(
                &mut stream,
                413,
                "application/json",
                &json_bytes(&serde_json::json!({"error":"headers too large"})),
            );
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default().to_string();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if content_length > MAX_BODY {
        return respond_raw(
            &mut stream,
            413,
            "application/json",
            &json_bytes(&serde_json::json!({"error":"request too large"})),
        );
    }

    // Exact loopback Host, whatever the path. A DNS-rebinding page cannot
    // reach the service under its own name.
    if !host_allowed(&headers, state.port) {
        return respond_json(
            &mut stream,
            403,
            &serde_json::json!({"error":"host refused"}),
        );
    }

    let body_start = header_end + 4;
    while buf.len() < body_start + content_length {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = &buf[body_start..buf.len().min(body_start + content_length)];
    let path = target.split('?').next().unwrap_or("/");

    // The page itself is public; every /api call must prove it knows the
    // run token and comes from this loopback origin. The Personal page's
    // two fixed build assets are public for the same reason and carry no
    // store data.
    if path == "/" && method == "GET" {
        return respond_page(&mut stream, state.role);
    }
    if method == "GET" {
        if path == "/assets/app.js" {
            return respond_raw(
                &mut stream,
                200,
                "text/javascript; charset=utf-8",
                APP_JS.as_bytes(),
            );
        }
        if path == "/assets/app.css" {
            return respond_raw(
                &mut stream,
                200,
                "text/css; charset=utf-8",
                APP_CSS.as_bytes(),
            );
        }
    }
    if !path.starts_with("/api/") {
        return respond_json(&mut stream, 404, &serde_json::json!({"error":"not found"}));
    }
    if !origin_allowed(&headers, state.port) {
        return respond_json(
            &mut stream,
            403,
            &serde_json::json!({"error":"origin refused"}),
        );
    }
    if !token_allowed(&headers, &state.token) {
        return respond_json(
            &mut stream,
            401,
            &serde_json::json!({"error":"missing or wrong session token"}),
        );
    }

    let parsed: Value = if body.is_empty() {
        Value::Null
    } else {
        match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => {
                return respond_json(
                    &mut stream,
                    400,
                    &serde_json::json!({"error":"the request body is not JSON"}),
                );
            }
        }
    };

    if path == "/api/invoke"
        && method == "POST"
        && parsed.as_object().is_some_and(|obj| obj.len() == 1)
        && let Some(args) = parsed.get("args").and_then(Value::as_array).and_then(|a| {
            a.iter()
                .map(|v| v.as_str().map(String::from))
                .collect::<Option<Vec<_>>>()
        })
        && let Some(picker) = recovery_picker(state.role, &args)
    {
        return std::thread::Builder::new()
            .spawn(move || {
                if let Err(e) = respond_json(&mut stream, 200, &pick_path(picker)) {
                    eprintln!("ksp: picker response failed: {e}");
                }
            })
            .map(|_| ());
    }
    let (status, answer) = route(state, &method, path, &parsed);
    respond_json(&mut stream, status, &answer)
}

/// Each desktop child owns one role and session. EOF drops the cached password.
fn desktop_session(
    state: &State,
    mut input: impl Read,
    mut output: impl Write,
) -> std::io::Result<()> {
    loop {
        let mut size = [0; 4];
        if input.read(&mut size[..1])? == 0 {
            return Ok(());
        }
        input.read_exact(&mut size[1..])?;
        let length = u32::from_be_bytes(size) as usize;
        if length > MAX_BODY {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        let mut frame = Zeroizing::new(vec![0; length]);
        input.read_exact(&mut frame)?;
        let request: Value = serde_json::from_slice(&frame)?;
        let path = request["path"]
            .as_str()
            .ok_or(std::io::ErrorKind::InvalidData)?;
        let (_, reply) = route(state, "POST", path, &request["body"]);
        let payload = Zeroizing::new(json_bytes(&reply));
        output.write_all(
            &u32::try_from(payload.len())
                .map_err(|_| std::io::ErrorKind::InvalidData)?
                .to_be_bytes(),
        )?;
        output.write_all(&payload)?;
        output.flush()?;
    }
}

// Both transports use the same permission checks and response document.
fn answer(status: u16, document: &Value) -> (u16, Value) {
    (status, document.clone())
}

fn route(state: &State, method: &str, path: &str, parsed: &Value) -> (u16, Value) {
    match (method, path) {
        ("POST", "/api/unlock") => handle_unlock(state, parsed),
        ("GET" | "POST", "/api/session") => answer(200, &state.session_json()),
        ("POST", "/api/cache") => handle_cache(state, parsed),
        ("POST", "/api/lock") => {
            state.clear_session();
            answer(200, &serde_json::json!({"ok": true, "locked": true}))
        }
        ("POST", "/api/invoke") => {
            let Some(arr) = parsed.get("args").and_then(|v| v.as_array()) else {
                return answer(
                    400,
                    &serde_json::json!({"error":"args must be an array of strings"}),
                );
            };
            let Some(args) = arr
                .iter()
                .map(|v| v.as_str().map(|s| s.to_string()))
                .collect::<Option<Vec<String>>>()
            else {
                return answer(
                    400,
                    &serde_json::json!({"error":"every arg must be a string"}),
                );
            };
            let stdin = parsed.get("stdin").and_then(|v| v.as_str());
            let given_password = parsed.get("password").and_then(|v| v.as_str());
            if recovery_picker(state.role, &args).is_some() {
                if parsed.as_object().is_none_or(|obj| obj.len() != 1) {
                    return answer(
                        400,
                        &serde_json::json!({"error":"Picker accepts only args"}),
                    );
                }
                return answer(
                    400,
                    &serde_json::json!({"error":"Choose a path in the desktop app."}),
                );
            }
            match dispatch(
                state,
                &args,
                stdin,
                given_password,
                parsed.get("bw_session").and_then(Value::as_str),
            ) {
                Ok(reply) => (200, reply),
                Err(e) => (400, e),
            }
        }
        _ => answer(404, &serde_json::json!({"error":"not found"})),
    }
}

/// UI-only requests never reach the CLI or accept paths, scripts or passwords.
fn recovery_picker(role: UiRole, args: &[String]) -> Option<platform::RecoveryPicker> {
    use platform::RecoveryPicker;
    let [action, kind] = args else { return None };
    if role != UiRole::ProtectedKeyspout || action != "pick-recovery" {
        return None;
    }
    match kind.as_str() {
        "archive" => Some(RecoveryPicker::Archive),
        "backup" => Some(RecoveryPicker::Backup),
        "folder" => Some(RecoveryPicker::Folder),
        _ => None,
    }
}

/// Keep a single picker open even across multiple browser tabs.
fn pick_path(picker: platform::RecoveryPicker) -> Value {
    static OPEN: Mutex<()> = Mutex::new(());
    let Ok(_guard) = OPEN.try_lock() else {
        return serde_json::json!({"ok":false,"stderr":"Finish the open file dialog first."});
    };
    match platform::current().choose_recovery_path(picker) {
        Ok(path) => serde_json::json!({"ok":true,"exit":0,"document":{"path":path}}),
        Err(_) => {
            serde_json::json!({"ok":false,"stderr":"Enter the path manually or open the picker on the Keyspout account’s desktop."})
        }
    }
}

fn handle_unlock(state: &State, parsed: &Value) -> (u16, Value) {
    if state.role == UiRole::ProtectedOperator {
        return answer(
            403,
            &serde_json::json!({"error":"this role has no vault access"}),
        );
    }
    let Some(password) = parsed.get("password").and_then(|v| v.as_str()) else {
        return answer(400, &serde_json::json!({"error":"password is required"}));
    };
    match ops::unlock(&state.store, password) {
        Ok(vault) => {
            if state.role == UiRole::ProtectedKeyspout
                && state
                    .protected_vault_id
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_deref()
                    .is_some_and(|id| id != vault.id)
            {
                return answer(
                    401,
                    &serde_json::json!({"ok":false,"exit":1,"document":null,"stdout":"","stderr":"ksp: the password does not open this vault"}),
                );
            }
            state.store_password(password);
            let mut info = state.session_json();
            if let Some(object) = info.as_object_mut() {
                object.insert("verified".into(), Value::Bool(true));
            }
            answer(200, &info)
        }
        Err(_) => answer(
            401,
            &serde_json::json!({"ok":false,"exit":1,"document":null,"stdout":"","stderr":"ksp: the password does not open this vault"}),
        ),
    }
}

fn handle_cache(state: &State, parsed: &Value) -> (u16, Value) {
    if state.role != UiRole::ProtectedKeyspout {
        return answer(
            403,
            &serde_json::json!({"error":"cache settings apply to the Protected Keyspout app role"}),
        );
    }
    let Some(minutes) = parsed.get("minutes").and_then(Value::as_u64) else {
        return answer(
            400,
            &serde_json::json!({"error":"minutes must be a whole number from 0 to 1440"}),
        );
    };
    if minutes > MAX_CACHE_MINUTES {
        return answer(
            400,
            &serde_json::json!({"error":"minutes must be a whole number from 0 to 1440"}),
        );
    }
    if let Err(e) = config::update(state.store.root(), |cfg| {
        cfg.ui_cache_minutes = Some(minutes);
    }) {
        return answer(
            500,
            &serde_json::json!({"error": format!("could not save the cache setting: {e}")}),
        );
    }
    if state.desktop && minutes < state.cache_minutes() {
        state.clear_session();
    }
    *state
        .cache_minutes
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = minutes;
    answer(200, &state.session_json())
}

/// Keep the cross-account service out of unrelated owner files. The OS
/// installer creates a separate staging directory that only the owner can write.
fn desktop_recovery_paths(args: &[&str], store: &Store) -> Result<(), Value> {
    use std::path::{Component, Path};
    let targets: &[&str] = match args {
        ["backup", destination] => &[*destination],
        ["restore", source, "--into", destination] => &[*source, *destination],
        ["migrate", "--from", source, "--into", destination]
        | ["migrate", "--into", destination, "--from", source] => &[*source, *destination],
        ["import", "--reviewed" | "--preview", source] if !source.starts_with('-') => &[*source],
        ["import", source] if !source.starts_with('-') => &[*source],
        _ => return Ok(()),
    };
    let owner = store
        .root()
        .parent()
        .ok_or_else(|| serde_json::json!({"error":"Cannot resolve the owner home."}))?;
    let staging = crate::platform::desktop_staging();
    for name in targets {
        let path = Path::new(name);
        let allowed = std::iter::once(owner).chain(staging).any(|base| {
            let Ok(tail) = path.strip_prefix(base) else {
                return false;
            };
            if tail.as_os_str().is_empty() || path.starts_with(store.root()) {
                return false;
            }
            let mut here = base.to_path_buf();
            for component in tail.components() {
                let Component::Normal(part) = component else {
                    return false;
                };
                if part.as_encoded_bytes().starts_with(b".") && part != ".env" {
                    return false;
                }
                here.push(part);
                match std::fs::symlink_metadata(&here) {
                    Ok(meta) if meta.is_symlink() => return false,
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return false,
                    _ => {}
                }
            }
            true
        });
        if !allowed {
            return Err(
                serde_json::json!({"error":"Use the Keyspout Recovery folder or a non-hidden location under the keyspout home. Upload Operator files from Import."}),
            );
        }
    }
    Ok(())
}

/// Enforce desktop confirmation on the owner side. A valid cached password
/// can serve list and review operations. Changes always need a fresh input.
fn desktop_vault_policy(
    state: &State,
    args: &[String],
    password: Option<&str>,
) -> Result<(), Value> {
    let args_ref: Vec<_> = args.iter().map(String::as_str).collect();
    desktop_recovery_paths(&args_ref, &state.store)?;
    let readonly = matches!(
        args_ref.as_slice(),
        ["status"]
            | ["agent", "pending" | "list"]
            | ["share", "requests"]
            | ["share", "review", _]
            | ["secret", "list", ..]
            | ["team", "list"]
            | ["team", "members", _]
            | ["import", "--preview", _]
    );
    if !readonly && password.is_none_or(str::is_empty) {
        return Err(serde_json::json!({"error":"Confirm this action in the secure vault prompt."}));
    }
    // Some maintenance and identity operations never read a CLI password.
    if !needs_password(state.role, args)
        && let Some(password) = password
        && ops::unlock(&state.store, password).is_err()
    {
        return Err(serde_json::json!({"error":"The password does not open this vault."}));
    }
    Ok(())
}

/// Check one invoke request against the commands the role offers, run the
/// CLI, and return the answer shape the page renders.
fn dispatch(
    state: &State,
    args: &[String],
    stdin: Option<&str>,
    given_password: Option<&str>,
    bw_session: Option<&str>,
) -> Result<Value, Value> {
    let setup_pending = state.role == UiRole::Personal && !state.store.is_setup();
    if !allow(state.role, args, setup_pending) {
        return Ok(serde_json::json!({
            "ok": false,
            "exit": 2,
            "document": null,
            "stdout": "",
            "stderr": "ksp: this command is not offered in the UI; use the CLI",
        }));
    }

    if state.desktop && state.role == UiRole::ProtectedKeyspout {
        desktop_vault_policy(state, args, given_password)?;
    }

    let first_word = args.first().map(String::as_str);
    let is_setup = state.role == UiRole::Personal && first_word == Some("setup");
    let is_reset = is_setup && args.iter().any(|a| a == "--reset");
    let keyspout_reset = state.role == UiRole::ProtectedKeyspout
        && first_word == Some("setup")
        && args.iter().any(|a| a == "--reset");
    let needs = needs_password(state.role, args);
    let cached = || state.take_cached_password();
    let password: Option<Zeroizing<String>> = if is_setup && !is_reset {
        match given_password {
            Some(p) if !p.is_empty() => Some(Zeroizing::new(p.to_string())),
            _ => return Err(serde_json::json!({"error": "setup needs a password"})),
        }
    } else if state.role == UiRole::Personal {
        // Personal status reports the secret count when the session holds the
        // password, and the other commands need it to open the vault.
        cached()
    } else if needs
        && state.role == UiRole::ProtectedKeyspout
        && given_password.is_some()
        && state.desktop
    {
        // Desktop reauthentication must win even when a session has a cached password.
        given_password
            .filter(|v| !v.is_empty())
            .map(|v| Zeroizing::new(v.to_owned()))
    } else if needs {
        // The cached password answers first. For Protected review/approve/deny
        // (and other vault commands) with caching off or expired, the page may
        // supply that action's password explicitly; it is never retained here.
        cached().or_else(|| {
            if state.role == UiRole::ProtectedKeyspout {
                given_password
                    .filter(|p| !p.is_empty())
                    .map(|p| Zeroizing::new(p.to_string()))
            } else {
                None
            }
        })
    } else {
        None
    };

    // Commands that need the vault refuse while the page is locked and no
    // password was supplied for this action.
    if needs && password.is_none() && !setup_pending {
        return Ok(serde_json::json!({
            "ok": false,
            "exit": 1,
            "document": null,
            "stdout": "",
            "stderr": "ksp: the vault is locked; unlock with the vault password first (or provide the password for this action)",
        }));
    }

    let exe = std::env::current_exe().map_err(|e| serde_json::json!({"error": e.to_string()}))?;
    let mut cmd = Command::new(exe);
    cmd.arg("--json")
        .args(args)
        .env_remove("KSP_PASSPHRASE")
        .env_remove(password_channel::ENV_FD)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if state.role == UiRole::Personal {
        cmd.env("KSP_HOME", state.store.root());
    }
    if state.desktop
        && state.role == UiRole::ProtectedKeyspout
        && args == ["import", "--from", "bitwarden"]
        && let Some(session) = bw_session
    {
        cmd.env("BW_SESSION", session);
    }
    let mut child = password_channel::spawn(&mut cmd, password.as_ref().map(|p| p.as_str()))
        .map_err(|e| serde_json::json!({"error": e.to_string()}))?;
    if let Some(text) = stdin
        && let Some(mut sink) = child.stdin.take()
    {
        let _ = sink.write_all(text.as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|e| serde_json::json!({"error": e.to_string()}))?;
    let exit = out.status.code().unwrap_or(1);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    let document = serde_json::from_str::<Value>(stdout.trim()).unwrap_or(Value::Null);

    // A successful Personal setup leaves the vault unlocked for this session.
    if exit == 0
        && is_setup
        && !is_reset
        && let Some(p) = given_password
    {
        state.store_password(p);
    }
    // A Personal reset deletes the vault; drop the cached password so the
    // page returns to Setup instead of staying unlocked over a missing vault.
    if exit == 0 && is_reset {
        state.clear_session();
    }
    // A successful Keyspout reset removes the vault, binding and marker and
    // installs nothing; drop the cached password and the old vault id.
    if exit == 0 && keyspout_reset {
        *state
            .protected_vault_id
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        state.clear_session();
        *state
            .last_decision
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
    }
    // Record the last Protected decision so a page reload after a lock can
    // still show what happened. No secret value is included.
    if exit == 0
        && state.role == UiRole::ProtectedKeyspout
        && args.first().map(String::as_str) == Some("share")
    {
        let action = args.get(1).map(String::as_str);
        if matches!(action, Some("approve" | "deny")) && document.is_object() {
            let doc = &document;
            let record = serde_json::json!({
                "request_id": args.get(2).cloned().unwrap_or_default(),
                "action": action.unwrap_or(""),
                "outcome": doc.get("state").cloned().unwrap_or(Value::Null),
                "existing": doc.get("existing").cloned().unwrap_or(Value::Bool(false)),
                "agent": doc.get("agent").cloned().unwrap_or(Value::Null),
                "share_ref": doc.get("share_ref").cloned().unwrap_or(Value::Null),
                "expires_at": doc.get("share_expires_at").cloned().unwrap_or(Value::Null),
                "uses": doc.get("uses").cloned().unwrap_or(Value::Null),
                "token_file": doc.get("token_file").cloned().unwrap_or(Value::Null),
                "decision_file": doc.get("decision_file").cloned().unwrap_or(Value::Null),
            });
            *state
                .last_decision
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(record);
        }
    }
    Ok(serde_json::json!({
        "ok": exit == 0,
        "exit": exit,
        "document": document,
        "stdout": stdout,
        "stderr": stderr,
    }))
}

/// Commands that need the unlocked vault password for this role.
fn needs_password(role: UiRole, args: &[String]) -> bool {
    let first = args.first().map(|s| s.as_str());
    match role {
        UiRole::Personal => {
            first == Some("share")
                || (first == Some("import") && !args.iter().any(|a| a == "--preview"))
                || (first == Some("setup") && args.iter().any(|a| a == "--reset"))
                || (first == Some("secret")
                    && matches!(
                        args.get(1).map(|s| s.as_str()),
                        Some("set" | "get" | "rm" | "list")
                    ))
        }
        UiRole::ProtectedKeyspout => match first {
            Some("share") => matches!(
                args.get(1).map(|s| s.as_str()),
                Some("review" | "approve" | "deny")
            ),
            Some("secret") => matches!(
                args.get(1).map(|s| s.as_str()),
                Some("set" | "get" | "rm" | "list")
            ),
            Some("import") => !args.iter().any(|a| a == "--preview"),
            Some("backup" | "restore" | "migrate") => true,
            Some("setup") => {
                args.len() == 4
                    && args[1] == "--reset"
                    && args[2] == "--confirm"
                    && args[3] == "reset"
            }
            _ => false,
        },
        UiRole::ProtectedOperator => false,
    }
}

fn plain(s: &str) -> bool {
    !s.is_empty() && !s.starts_with('-')
}

fn number(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_digit())
}

/// Whether a command shape is offered for a role.
fn allow(role: UiRole, args: &[String], setup_pending: bool) -> bool {
    match role {
        UiRole::Personal => allow_personal(args, setup_pending),
        UiRole::ProtectedOperator => allow_operator(args),
        UiRole::ProtectedKeyspout => allow_keyspout(args),
    }
}

/// The Personal allowlist: every Personal CLI operation the page offers.
fn allow_personal(args: &[String], setup_pending: bool) -> bool {
    let Some(first) = args.first().map(|s| s.as_str()) else {
        return false;
    };
    let is_flag = |s: &str| s.starts_with('-');
    match first {
        "status" | "sweep" => args.len() == 1,
        "setup" => {
            if !setup_pending {
                // A reset is the only setup available once a vault exists,
                // and it needs the typed phrase. `--yes` is never allowed
                // here: the page asks the operator to type `reset`.
                return args.len() == 4
                    && args[1] == "--reset"
                    && args[2] == "--confirm"
                    && args[3] == "reset";
            }
            // setup [--agent NAME] [--interval-secs N] [--no-scheduler]
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--agent" => {
                        if i + 1 >= args.len() || is_flag(&args[i + 1]) {
                            return false;
                        }
                        i += 2;
                    }
                    "--interval-secs" => {
                        if i + 1 >= args.len() || !number(&args[i + 1]) {
                            return false;
                        }
                        i += 2;
                    }
                    "--no-scheduler" => i += 1,
                    _ => return false,
                }
            }
            true
        }
        "secret" => allow_secret(args),
        "import" => allow_import(args),
        "token" => match (args.len(), args.get(1).map(String::as_str)) {
            (2, Some("list")) => true,
            (3, Some("inspect")) => args.get(2).is_some_and(|s| plain(s)),
            _ => false,
        },
        "agent" => match args.get(1).map(|s| s.as_str()) {
            Some("list") => args.len() == 2,
            Some("add" | "rm") => args.len() == 3 && plain(&args[2]),
            _ => false,
        },
        "share" => {
            // share NAME --with AGENT [--for D] [--uses N] [--out PATH]
            if args.len() < 4 || !plain(&args[1]) {
                return false;
            }
            let mut i = 2;
            let mut saw_with = false;
            while i < args.len() {
                let flag = args[i].as_str();
                if !matches!(flag, "--with" | "--for" | "--uses" | "--out") {
                    return false;
                }
                if i + 1 >= args.len() || args[i + 1].is_empty() {
                    return false;
                }
                if flag == "--with" {
                    saw_with = true;
                }
                i += 2;
            }
            saw_with
        }
        "revoke" => match args.len() {
            2 => plain(&args[1]),
            4 => plain(&args[1]) && args[2] == "--expected-ephemeral" && plain(&args[3]),
            _ => false,
        },
        "run" => {
            // run --token PATH [--agent NAME] -- COMMAND...
            if args.get(1).map(String::as_str) != Some("--token")
                || !args.get(2).is_some_and(|s| plain(s))
            {
                return false;
            }
            let mut i = 3;
            if args.get(i).map(String::as_str) == Some("--agent") {
                if !args.get(i + 1).is_some_and(|s| plain(s)) {
                    return false;
                }
                i += 2;
            }
            if args.get(i).map(String::as_str) != Some("--") {
                return false;
            }
            i += 1;
            i < args.len() && !args[i].is_empty()
        }
        "team" => allow_team(args),
        _ => false,
    }
}

fn allow_secret(args: &[String]) -> bool {
    match args.get(1).map(|s| s.as_str()) {
        Some("set" | "get" | "rm") => args.len() == 3 && plain(&args[2]),
        Some("list") => args.len() == 2 || (args.len() == 3 && args[2] == "--all"),
        _ => false,
    }
}

fn allow_import(args: &[String]) -> bool {
    match (
        args.len(),
        args.get(1).map(String::as_str),
        args.get(2).map(String::as_str),
    ) {
        (3, Some("--reviewed"), Some(path)) => plain(path),
        (2, Some("--stdin"), _) => true,
        (2, Some(path), _) => plain(path),
        (3, Some("--from"), Some("bitwarden")) => true,
        (3, Some("--preview"), Some(value)) => plain(value) || value == "--stdin",
        _ => false,
    }
}

fn allow_team(args: &[String]) -> bool {
    match args.get(1).map(String::as_str) {
        Some("list") => args.len() == 2,
        Some("join" | "leave" | "members") => args.len() == 3 && plain(&args[2]),
        _ => false,
    }
}

/// The Protected Operator allowlist: enroll, request, poll, fetch and run.
/// No vault, secret, review or approval verb is reachable here.
fn allow_operator(args: &[String]) -> bool {
    let Some(first) = args.first().map(|s| s.as_str()) else {
        return false;
    };
    match first {
        "status" => args.len() == 1,
        "share" => match args.get(1).map(|s| s.as_str()) {
            Some("catalog") => args.len() == 2,
            Some("request") => {
                // share request NAME --agent AGENT [--for D] [--uses N]
                if args.len() < 5 || !plain(&args[2]) {
                    return false;
                }
                let mut i = 3;
                let mut agent = false;
                let mut seen_for = false;
                let mut seen_uses = false;
                while i < args.len() {
                    match args[i].as_str() {
                        "--agent" if !agent && args.get(i + 1).is_some_and(|s| plain(s)) => {
                            agent = true;
                            i += 2;
                        }
                        "--for" if !seen_for && args.get(i + 1).is_some_and(|s| plain(s)) => {
                            seen_for = true;
                            i += 2;
                        }
                        "--uses" if !seen_uses && args.get(i + 1).is_some_and(|s| number(s)) => {
                            seen_uses = true;
                            i += 2;
                        }
                        _ => return false,
                    }
                }
                agent
            }
            Some("status" | "fetch") => {
                args.len() == 5 && plain(&args[2]) && args[3] == "--agent" && plain(&args[4])
            }
            Some("requests-own") => {
                args.len() == 2 || (args.len() == 4 && args[2] == "--agent" && plain(&args[3]))
            }
            _ => false,
        },
        "agent" => {
            (args.len() == 2 && args[1] == "list")
                || (args.len() == 3 && args[1] == "enroll" && plain(&args[2]))
        }
        "run" => {
            // run --token PATH --agent NAME -- COMMAND...
            args.get(1).map(String::as_str) == Some("--token")
                && args.get(2).is_some_and(|s| plain(s))
                && args.get(3).map(String::as_str) == Some("--agent")
                && args.get(4).is_some_and(|s| plain(s))
                && args.get(5).map(String::as_str) == Some("--")
                && args.len() > 6
                && !args[6].is_empty()
        }
        "team" => allow_team(args),
        _ => false,
    }
}

/// The Protected Keyspout allowlist: review, approve, deny, approve
/// enrollments, manage secrets and recover. No request, status, fetch or run
/// verb is reachable here.
fn allow_keyspout(args: &[String]) -> bool {
    let Some(first) = args.first().map(|s| s.as_str()) else {
        return false;
    };
    match first {
        "status" | "sweep" => args.len() == 1,
        "setup" => {
            args.len() == 4 && args[1] == "--reset" && args[2] == "--confirm" && args[3] == "reset"
        }
        "share" => match args.get(1).map(|s| s.as_str()) {
            Some("requests") => args.len() == 2,
            Some("review" | "approve" | "deny") => args.len() == 3 && plain(&args[2]),
            _ => false,
        },
        "agent" => match args.get(1).map(|s| s.as_str()) {
            Some("list") => args.len() == 2,
            Some("pending") => args.len() == 2,
            Some("approve") => {
                args.len() == 5
                    && plain(&args[2])
                    && args[3] == "--reviewed"
                    && args[4].len() == 64
                    && args[4].bytes().all(|b| b.is_ascii_hexdigit())
            }
            Some("rm") => args.len() == 3 && plain(&args[2]),
            _ => false,
        },
        "secret" => allow_secret(args),
        "import" => allow_import(args),
        "backup" => args.len() == 2 && plain(&args[1]),
        "restore" => args.len() == 4 && plain(&args[1]) && args[2] == "--into" && plain(&args[3]),
        "migrate" => {
            args.len() == 5
                && ((args[1] == "--from"
                    && plain(&args[2])
                    && args[3] == "--into"
                    && plain(&args[4]))
                    || (args[1] == "--into"
                        && plain(&args[2])
                        && args[3] == "--from"
                        && plain(&args[4])))
        }
        "team" => allow_team(args),
        _ => false,
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn respond_json(stream: &mut TcpStream, status: u16, v: &Value) -> std::io::Result<()> {
    respond_raw(stream, status, "application/json", &json_bytes(v))
}

fn respond_page(stream: &mut TcpStream, role: UiRole) -> std::io::Result<()> {
    let page = role.page();
    // Every role page is a self-hosted React build whose only script is
    // /assets/app.js; no inline script is allowed.
    let csp = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'none'".to_string();
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: {csp}\r\nConnection: close\r\n\r\n",
        page.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(page.as_bytes())?;
    stream.flush()
}

fn respond_raw(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn test_state(role: UiRole) -> State {
        State {
            store: Store::at(std::env::temp_dir().join("ksp-ui-unit-state")),
            role,
            session: Mutex::new(None),
            desktop: false,
            token: "token".into(),
            port: 1234,
            protected_vault_id: Mutex::new(None),
            cache_minutes: Mutex::new(if role == UiRole::ProtectedKeyspout {
                DEFAULT_CACHE_MINUTES
            } else {
                0
            }),
            last_decision: Mutex::new(None),
        }
    }

    #[cfg(unix)]
    #[test]
    fn desktop_recovery_keeps_owner_operations_in_staging() {
        let temp = std::env::temp_dir().join(format!(
            "ksp-owner-policy-{}-{}",
            std::process::id(),
            keyspout_core::crypto::random_hex(10).unwrap()
        ));
        std::fs::create_dir(&temp).unwrap();
        let state = Store::at(temp.join(".keyspout"));
        let target = temp.join("archive");
        let archive = target.to_str().unwrap();
        assert!(desktop_recovery_paths(&["backup", archive], &state).is_ok());
        std::os::unix::fs::symlink("/", temp.join("link")).unwrap();
        for name in [
            "link/file",
            "..",
            "../outside",
            ".keyspout/vault.json",
            ".ssh/config",
        ] {
            let file = temp.join(name);
            assert!(
                desktop_recovery_paths(&["import", "--preview", file.to_str().unwrap()], &state)
                    .is_err()
            );
        }
        assert!(
            desktop_recovery_paths(&["restore", archive, "--into", "/tmp/outside"], &state)
                .is_err()
        );
        assert!(desktop_recovery_paths(&["import", "--preview", "--stdin"], &state).is_ok());
        std::fs::remove_file(temp.join("link")).unwrap();
        std::fs::remove_dir(temp).unwrap();
    }

    #[test]
    fn desktop_cache_cannot_authorize_a_write_or_reveal() {
        let mut state = test_state(UiRole::ProtectedKeyspout);
        state.desktop = true;
        state.store_password("synthetic");
        for command in [
            vec!["secret", "get", "NAME"],
            vec!["secret", "rm", "NAME"],
            vec!["share", "approve", "id"],
            vec!["agent", "rm", "agent"],
            vec!["backup", "archive"],
            vec!["import", "--stdin"],
            vec!["setup", "--reset", "--confirm", "reset"],
        ] {
            assert!(desktop_vault_policy(&state, &args(&command), None).is_err());
        }
        assert!(desktop_vault_policy(&state, &args(&["secret", "list"]), None).is_ok());
    }

    #[test]
    fn desktop_round_trip_preserves_role_and_rejects_malformed_frames() {
        let state = test_state(UiRole::ProtectedOperator);
        let mut frames = Vec::new();
        for message in [
            serde_json::json!({"path":"/api/session","body":{}}),
            serde_json::json!({"path":"/api/invoke","body":{"args":["secret","list"]}}),
            serde_json::json!({"path":"/api/unlock","body":{}}),
            serde_json::json!({"path":"/api/no-such-operation","body":{}}),
        ] {
            let frame = json_bytes(&message);
            frames.extend((frame.len() as u32).to_be_bytes());
            frames.extend(frame);
        }
        let mut responses = vec![];
        desktop_session(&state, frames.as_slice(), &mut responses).unwrap();
        let mut source = responses.as_slice();
        let mut receive = || -> Value {
            let mut size = [0; 4];
            source.read_exact(&mut size).unwrap();
            let mut payload = vec![0; u32::from_be_bytes(size) as usize];
            source.read_exact(&mut payload).unwrap();
            serde_json::from_slice(&payload).unwrap()
        };
        assert_eq!(receive()["role"], "protected-operator");
        assert_eq!(receive()["ok"], false);
        assert!(receive()["error"].is_string());
        assert!(receive()["error"].is_string());
        assert!(source.is_empty());
        for malformed in [
            vec![0, 0],
            vec![0, 0, 0, 4, 0],
            u32::MAX.to_be_bytes().to_vec(),
            vec![0, 0, 0, 1, b'{'],
        ] {
            assert!(desktop_session(&state, malformed.as_slice(), std::io::sink()).is_err());
        }
    }

    #[test]
    fn only_keyspout_can_choose_fixed_recovery_paths() {
        for kind in ["archive", "backup", "folder"] {
            let input = args(&["pick-recovery", kind]);
            for role in [
                UiRole::Personal,
                UiRole::ProtectedOperator,
                UiRole::ProtectedKeyspout,
            ] {
                assert_eq!(
                    recovery_picker(role, &input).is_some(),
                    role == UiRole::ProtectedKeyspout
                );
                assert!(!allow(role, &input, false));
            }
        }
        for input in [
            args(&["pick-recovery", "script"]),
            args(&["pick-recovery", "archive", "extra"]),
        ] {
            assert!(recovery_picker(UiRole::ProtectedKeyspout, &input).is_none());
        }
    }

    #[test]
    fn personal_allowlist_permits_the_cli_shapes_and_refuses_the_rest() {
        let allow = |list: &[&str], pending: bool| allow(UiRole::Personal, &args(list), pending);
        assert!(allow(&["status"], true));
        assert!(allow(&["setup"], true));
        assert!(allow(&["setup", "--agent", "cursor"], true));
        assert!(!allow(&["setup"], false));
        assert!(allow(&["secret", "list"], false));
        assert!(allow(&["secret", "set", "K"], false));
        assert!(!allow(&["secret", "set", "--bad"], false));
        assert!(allow(&["import", "/tmp/a.env"], false));
        assert!(allow(&["import", "--from", "bitwarden"], false));
        assert!(!allow(&["import", "--from", "other"], false));
        assert!(allow(&["import", "--stdin"], false));
        assert!(allow(&["import", "--preview", "/tmp/a.env"], false));
        assert!(allow(&["import", "--preview", "--stdin"], false));
        assert!(!allow(
            &["import", "--preview", "--from", "bitwarden"],
            false
        ));
        assert!(!allow(&["import", "--stdin", "/tmp/a.env"], false));
        assert!(allow(&["token", "list"], false));
        assert!(allow(&["token", "inspect", "/tmp/t.ksp"], false));
        assert!(!allow(&["token", "inspect"], false));
        assert!(!allow(&["token", "list", "extra"], false));
        assert!(allow(&["setup", "--reset", "--confirm", "reset"], false));
        assert!(!allow(&["setup", "--reset"], false));
        assert!(!allow(&["setup", "--reset", "--yes"], false));
        assert!(!allow(&["setup", "--reset", "--confirm", "yes"], false));
        assert!(allow(&["agent", "add", "cursor"], false));
        assert!(allow(
            &[
                "share", "K", "--with", "cursor", "--for", "1h", "--uses", "2"
            ],
            false
        ));
        assert!(!allow(&["share", "K", "--for", "1h"], false));
        assert!(allow(&["revoke", "/tmp/t.ksp"], false));
        assert!(allow(&["run", "--token", "t.ksp", "--", "env"], false));
        assert!(allow(
            &[
                "run", "--token", "t.ksp", "--agent", "cursor", "--", "sh", "-c", "true"
            ],
            false
        ));
        assert!(!allow(&["run", "--token", "t.ksp", "--", ""], false));
        assert!(!allow(&["run", "--token", "t.ksp", "env"], false));
        assert!(!allow(&["run", "--token", "--bad", "--", "env"], false));
        assert!(allow(&["team", "list"], false));
        assert!(allow(&["team", "join", "acme"], false));
        assert!(!allow(&["team", "join"], false));
        assert!(!allow(&["ui"], false));
        assert!(!allow(&[], false));
    }

    #[test]
    fn needs_password_skips_read_models_and_preview() {
        let personal = |list: &[&str]| needs_password(UiRole::Personal, &args(list));
        let keyspout = |list: &[&str]| needs_password(UiRole::ProtectedKeyspout, &args(list));
        assert!(!personal(&["token", "list"]));
        assert!(!personal(&["token", "inspect", "/tmp/t.ksp"]));
        assert!(!personal(&["import", "--preview", "/tmp/a.env"]));
        assert!(!personal(&["import", "--preview", "--stdin"]));
        assert!(personal(&["import", "--stdin"]));
        assert!(personal(&["import", "/tmp/a.env"]));
        assert!(personal(&["setup", "--reset", "--confirm", "reset"]));
        assert!(!keyspout(&["import", "--preview", "--stdin"]));
        assert!(keyspout(&["import", "--stdin"]));
        assert!(keyspout(&["import", "--reviewed", "/tmp/file.env"]));
        assert!(keyspout(&["setup", "--reset", "--confirm", "reset"]));
        assert!(!keyspout(&["setup", "--reset", "--yes"]));
    }

    #[test]
    fn operator_allowlist_has_no_vault_or_review_verbs() {
        let allow = |list: &[&str]| allow(UiRole::ProtectedOperator, &args(list), false);
        for ok in [
            vec!["status"],
            vec!["share", "catalog"],
            vec!["share", "request", "DATABASE_URL", "--agent", "build"],
            vec![
                "share",
                "request",
                "DATABASE_URL",
                "--agent",
                "build",
                "--for",
                "1h",
                "--uses",
                "2",
            ],
            vec!["share", "status", "abc", "--agent", "build"],
            vec!["share", "fetch", "abc", "--agent", "build"],
            vec!["share", "requests-own"],
            vec!["share", "requests-own", "--agent", "build"],
            vec!["agent", "list"],
            vec!["agent", "enroll", "build"],
            vec![
                "run",
                "--token",
                "/Users/me/.keyspout-agents/build/requests/abc/token.ksp",
                "--agent",
                "build",
                "--",
                "env",
            ],
            vec!["team", "list"],
        ] {
            assert!(allow(&ok), "operator should allow {ok:?}");
        }
        for denied in [
            vec!["secret", "list"],
            vec!["secret", "get", "K"],
            vec!["import", "/tmp/a.env"],
            vec!["share", "requests"],
            vec!["share", "review", "abc"],
            vec!["share", "approve", "abc"],
            vec!["share", "deny", "abc"],
            vec!["agent", "pending"],
            vec![
                "agent",
                "approve",
                "build",
                "--reviewed",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ],
            vec!["agent", "approve", "build"],
            vec!["agent", "add", "build"],
            vec!["agent", "rm", "build"],
            vec!["sweep"],
            vec!["backup", "/tmp/b"],
            vec!["restore", "/tmp/b", "--into", "/tmp/r"],
            vec!["migrate", "--from", "/tmp/a", "--into", "/tmp/b"],
            vec!["setup"],
            vec!["setup", "--reset"],
            vec!["token", "list"],
            vec!["token", "inspect", "/tmp/t.ksp"],
            vec!["install"],
            vec!["ui"],
            vec!["revoke", "/tmp/t"],
            vec!["run", "--token", "/tmp/t.ksp", "--", "env"],
        ] {
            assert!(!allow(&denied), "operator must refuse {denied:?}");
        }
    }

    #[test]
    fn keyspout_allowlist_has_no_request_fetch_or_run_verbs() {
        let allow = |list: &[&str]| allow(UiRole::ProtectedKeyspout, &args(list), false);
        for ok in [
            vec!["status"],
            vec!["share", "requests"],
            vec!["share", "review", "abc"],
            vec!["share", "approve", "abc"],
            vec!["share", "deny", "abc"],
            vec!["agent", "list"],
            vec!["agent", "pending"],
            vec![
                "agent",
                "approve",
                "build",
                "--reviewed",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ],
            vec!["agent", "rm", "build"],
            vec!["secret", "list"],
            vec!["secret", "set", "K"],
            vec!["secret", "get", "K"],
            vec!["secret", "rm", "K"],
            vec!["import", "/tmp/a.env"],
            vec!["import", "--stdin"],
            vec!["import", "--preview", "--stdin"],
            vec!["import", "--from", "bitwarden"],
            vec!["sweep"],
            vec!["setup", "--reset", "--confirm", "reset"],
            vec!["backup", "/tmp/backup.ksp"],
            vec!["restore", "/tmp/backup.ksp", "--into", "/tmp/restored"],
            vec![
                "migrate",
                "--from",
                "/tmp/personal",
                "--into",
                "/tmp/protected",
            ],
            vec![
                "migrate",
                "--into",
                "/tmp/protected",
                "--from",
                "/tmp/personal",
            ],
            vec!["team", "list"],
        ] {
            assert!(allow(&ok), "keyspout should allow {ok:?}");
        }
        for denied in [
            vec!["share", "catalog"],
            vec!["share", "request", "K", "--agent", "build"],
            vec!["share", "status", "abc", "--agent", "build"],
            vec!["share", "fetch", "abc", "--agent", "build"],
            vec!["agent", "enroll", "build"],
            vec!["agent", "approve", "build"],
            vec!["agent", "approve", "build", "--reviewed", "abc"],
            vec!["agent", "pending", "build"],
            vec!["agent", "add", "build"],
            vec![
                "run",
                "--token",
                "/tmp/t.ksp",
                "--agent",
                "build",
                "--",
                "env",
            ],
            vec!["revoke", "/tmp/t.ksp"],
            vec!["share", "K", "--with", "build"],
            vec!["token", "list"],
            vec!["token", "inspect", "/tmp/t.ksp"],
            vec!["setup"],
            vec!["setup", "--reset", "--yes"],
            vec!["setup", "--reset", "--confirm", "yes"],
            vec!["install"],
            vec!["ui"],
        ] {
            assert!(!allow(&denied), "keyspout must refuse {denied:?}");
        }
    }

    #[test]
    fn role_dispatch_refuses_the_other_roles_commands() {
        let operator = test_state(UiRole::ProtectedOperator);
        for denied in [
            vec!["secret", "get", "K"],
            vec!["share", "review", "abc"],
            vec!["share", "approve", "abc"],
        ] {
            let ans = dispatch(&operator, &args(&denied), None, None, None).expect("answer");
            assert_eq!(ans["ok"], false);
            assert_eq!(ans["exit"], 2);
            assert!(
                ans["stderr"]
                    .as_str()
                    .unwrap()
                    .contains("not offered in the UI"),
                "{ans}"
            );
        }
        let keyspout = test_state(UiRole::ProtectedKeyspout);
        for denied in [
            vec!["share", "request", "K", "--agent", "build"],
            vec!["share", "fetch", "abc", "--agent", "build"],
            vec!["run", "--token", "/tmp/t", "--agent", "build", "--", "env"],
        ] {
            let ans = dispatch(&keyspout, &args(&denied), None, None, None).expect("answer");
            assert_eq!(ans["ok"], false);
            assert_eq!(ans["exit"], 2);
            assert!(
                ans["stderr"]
                    .as_str()
                    .unwrap()
                    .contains("not offered in the UI"),
                "{ans}"
            );
        }
    }

    #[test]
    fn host_origin_and_token_checks_are_exact() {
        let mut headers = HashMap::new();
        headers.insert("host".to_string(), "127.0.0.1:4181".to_string());
        assert!(host_allowed(&headers, 4181));
        assert!(!host_allowed(&headers, 4182));
        headers.insert("host".to_string(), "evil.example:4181".to_string());
        assert!(!host_allowed(&headers, 4181));
        headers.remove("host");
        assert!(!host_allowed(&headers, 4181));

        headers.insert("origin".to_string(), "http://127.0.0.1:4181".to_string());
        assert!(origin_allowed(&headers, 4181));
        headers.insert("origin".to_string(), "http://127.0.0.1:9".to_string());
        assert!(!origin_allowed(&headers, 4181));
        headers.insert(
            "origin".to_string(),
            "http://127.0.0.1.evil.example".to_string(),
        );
        assert!(!origin_allowed(&headers, 4181));
        headers.remove("origin");
        assert!(origin_allowed(&headers, 4181));

        headers.insert("authorization".to_string(), "Bearer secret".to_string());
        assert!(token_allowed(&headers, "secret"));
        assert!(!token_allowed(&headers, "other"));
        headers.remove("authorization");
        assert!(!token_allowed(&headers, "secret"));
    }

    #[test]
    fn no_role_offers_the_ui_command_recursively() {
        for role in [
            UiRole::Personal,
            UiRole::ProtectedOperator,
            UiRole::ProtectedKeyspout,
        ] {
            assert!(!allow(role, &args(&["ui"]), false));
            assert!(!allow(role, &args(&["ui", "--port", "0"]), false));
        }
    }

    #[test]
    fn each_role_page_names_only_its_own_role() {
        assert!(PAGE_PERSONAL.contains("Keyspout"));
        assert!(PAGE_PERSONAL.contains("/assets/app.js"));
        assert!(APP_JS.contains("Keyspout"));
        assert!(!APP_CSS.is_empty());
        assert!(PAGE_PROTECTED_OPERATOR.contains("Protected Operator"));
        assert!(!PAGE_PROTECTED_OPERATOR.contains("Protected Keyspout app"));
        assert!(PAGE_PROTECTED_OPERATOR.contains("/assets/app.js"));
        assert!(PAGE_PROTECTED_KEYSPOUT.contains("Protected Keyspout app"));
        assert!(!PAGE_PROTECTED_KEYSPOUT.contains("Protected Operator"));
        assert!(PAGE_PROTECTED_KEYSPOUT.contains("/assets/app.js"));
    }

    #[test]
    fn keyspout_cache_defaults_to_fifteen_minutes_and_clears_on_expiry() {
        let state = test_state(UiRole::ProtectedKeyspout);
        assert_eq!(state.cache_minutes(), DEFAULT_CACHE_MINUTES);
        let before = ops::now();
        state.store_password("secret-password");
        let (locked, expires) = state.session_snapshot();
        assert!(!locked);
        let expires = expires.expect("keyspout cache has an absolute expiry");
        assert!(expires >= before.saturating_add(15 * 60));
        assert!(expires <= ops::now().saturating_add(15 * 60));
        assert_eq!(
            state.take_cached_password().as_deref().map(String::as_str),
            Some("secret-password")
        );

        // Move the expiry into the past: the value is dropped and the
        // session reports locked with no remaining time.
        {
            let mut guard = state.session.lock().unwrap();
            guard.as_mut().unwrap().expires_at = Some(ops::now().saturating_sub(1));
        }
        assert!(state.take_cached_password().is_none());
        assert!(state.session_snapshot().0);
        let info = state.session_json();
        assert_eq!(info["locked"], true);
        assert_eq!(info["cache"]["enabled"], true);
        assert!(info["cache"]["expires_at"].is_null());
        assert!(info["cache"]["remaining_secs"].is_null());
    }

    #[test]
    fn keyspout_cache_off_never_retains_the_password() {
        let state = test_state(UiRole::ProtectedKeyspout);
        state.store_password("old-password");
        assert!(!state.session_snapshot().0);
        *state.cache_minutes.lock().unwrap() = 0;
        state.store_password("secret-password");
        assert!(state.session_snapshot().0);
        assert!(state.take_cached_password().is_none());
        let info = state.session_json();
        assert_eq!(info["locked"], true);
        assert_eq!(info["cache"]["enabled"], false);
        assert_eq!(info["cache"]["minutes"], 0);
        assert!(info["cache"]["expires_at"].is_null());
    }

    #[test]
    fn changing_the_cache_setting_leaves_the_current_expiry_unchanged() {
        let state = test_state(UiRole::ProtectedKeyspout);
        state.store_password("secret-password");
        let (_, expires) = state.session_snapshot();
        assert!(expires.is_some());
        *state.cache_minutes.lock().unwrap() = 5;
        let (locked, after) = state.session_snapshot();
        assert!(!locked);
        assert_eq!(after, expires);
        assert_eq!(state.cache_minutes(), 5);
        // Lock clears the cached password immediately.
        state.clear_session();
        assert!(state.session_snapshot().0);
        assert!(state.take_cached_password().is_none());
    }

    #[test]
    fn personal_session_stays_until_lock_without_expiry() {
        let state = test_state(UiRole::Personal);
        state.store_password("secret-password");
        let (locked, expires) = state.session_snapshot();
        assert!(!locked);
        assert!(expires.is_none());
        assert_eq!(
            state.take_cached_password().as_deref().map(String::as_str),
            Some("secret-password")
        );
    }

    #[test]
    fn cache_minutes_are_read_from_config_with_a_bounded_default() {
        let root = std::env::temp_dir().join(format!(
            "ksp-ui-cache-test-{}-{}",
            std::process::id(),
            ops::now()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let store = Store::at(&root);
        assert_eq!(initial_cache_minutes(&store, UiRole::ProtectedKeyspout), 15);
        assert_eq!(initial_cache_minutes(&store, UiRole::Personal), 0);
        config::update(&root, |cfg| cfg.ui_cache_minutes = Some(30)).unwrap();
        assert_eq!(initial_cache_minutes(&store, UiRole::ProtectedKeyspout), 30);
        config::update(&root, |cfg| cfg.ui_cache_minutes = Some(0)).unwrap();
        assert_eq!(initial_cache_minutes(&store, UiRole::ProtectedKeyspout), 0);
        config::update(&root, |cfg| cfg.ui_cache_minutes = Some(99999)).unwrap();
        assert_eq!(
            initial_cache_minutes(&store, UiRole::ProtectedKeyspout),
            MAX_CACHE_MINUTES
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
