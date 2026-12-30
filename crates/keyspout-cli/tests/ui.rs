//! End-to-end checks of `ksp ui`: a real service, real CLI invocations.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_ksp");
const PASS: &str = "correct horse battery staple";

struct Ui {
    child: Child,
    addr: String,
    token: String,
    dir: PathBuf,
}

impl Drop for Ui {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Ui {
    fn start() -> Ui {
        let dir = std::env::temp_dir().join(format!(
            "ksp-ui-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let home = dir.join("home");
        let mut child = Command::new(BIN)
            .args(["ui", "--port", "0", "--json"])
            .env("KSP_HOME", &home)
            .env("KSP_PROTECTED_TEST_BUILD", "1")
            .env("KSP_PROTECTED_TEST_ROOT", dir.join("protected-root"))
            .env_remove("KSP_PASSPHRASE")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn ksp ui");
        let mut reader = BufReader::new(child.stdout.as_mut().unwrap());
        let mut text = String::new();
        let doc: serde_json::Value = loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).expect("read the url line");
            assert!(
                n > 0,
                "ksp ui closed stdout before printing its URL: {text}"
            );
            text.push_str(&line);
            if let Ok(doc) = serde_json::from_str::<serde_json::Value>(&text) {
                break doc;
            }
        };
        let url = doc["url"].as_str().expect("url").to_string();
        let (base, token) = url.split_once("/?t=").expect("url has the token");
        let addr = base.trim_start_matches("http://").to_string();
        Ui {
            child,
            addr,
            token: token.to_string(),
            dir,
        }
    }

    fn http(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> (u16, String) {
        let mut stream = TcpStream::connect(&self.addr).expect("connect ui");
        let body = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            self.addr
        );
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if !body.is_empty() || method == "POST" {
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req.push_str("\r\n");
        req.push_str(body);
        stream.write_all(req.as_bytes()).unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").expect("http response");
        let status: u16 = head
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        (status, body.to_string())
    }

    fn invoke(&self, body: serde_json::Value) -> serde_json::Value {
        let auth = format!("Bearer {}", self.token);
        let (status, text) = self.http(
            "POST",
            "/api/invoke",
            &[("Authorization", auth.as_str())],
            Some(&body.to_string()),
        );
        assert_eq!(status, 200, "invoke answered {status}: {text}");
        serde_json::from_str(&text).unwrap()
    }

    fn run(&self, args: &[&str], stdin: Option<&str>) -> serde_json::Value {
        let mut body = serde_json::json!({"args": args});
        if let Some(s) = stdin {
            body["stdin"] = serde_json::json!(s);
        }
        self.invoke(body)
    }

    fn invoke_ok(&self, args: &[&str], stdin: Option<&str>) -> serde_json::Value {
        let ans = self.run(args, stdin);
        assert_eq!(ans["ok"], true, "expected ok from {args:?}: {ans}");
        ans
    }
}

#[test]
fn the_ui_mirrors_every_operation_through_invoke() {
    let ui = Ui::start();

    let picker = ui.invoke(serde_json::json!({"args":["pick-recovery","archive"]}));
    assert_eq!(picker["ok"], false);

    // The page is served before setup; every call is guarded. The React
    // bundle carries the controls, so the checks read both fixed assets.
    let (status, page) = ui.http("GET", "/", &[], None);
    assert_eq!(status, 200);
    assert!(page.contains("/assets/app.js") && page.contains("/assets/app.css"));
    let (status, js) = ui.http("GET", "/assets/app.js", &[], None);
    assert_eq!(status, 200);
    let (status, css) = ui.http("GET", "/assets/app.css", &[], None);
    assert_eq!(status, 200);
    assert!(js.contains("setup-card") && js.contains("share-card"));
    for id in [
        "secrets-card",
        "import-card",
        "agents-card",
        "share-card",
        "run-card",
        "run-token",
        "team-card",
        "team-go",
        "sweep-card",
        "setup-mode",
    ] {
        assert!(js.contains(id), "the master page is missing {id}");
    }
    assert!(css.to_lowercase().contains("--color-primary:#aff33e"));
    assert!(js.contains("ksp run --token"));

    let (status, _) = ui.http("POST", "/api/invoke", &[], Some(r#"{"args":["status"]}"#));
    assert_eq!(status, 401);

    let auth = format!("Bearer {}", ui.token);
    let (status, body) = ui.http(
        "POST",
        "/api/invoke",
        &[("Authorization", &auth), ("Origin", "http://evil.example")],
        Some(r#"{"args":["status"]}"#),
    );
    assert_eq!(status, 403, "{body}");

    // Before setup, status refuses with the CLI sentence.
    let ans = ui.run(&["status"], None);
    assert_eq!(ans["ok"], false);
    assert!(
        ans["stderr"].as_str().unwrap().contains("not set up"),
        "{ans}"
    );

    // Setup through invoke with a password; after it the session is unlocked.
    let setup = ui.invoke(serde_json::json!({
        "args": ["setup", "--agent", "cursor"],
        "password": PASS,
    }));
    assert_eq!(setup["ok"], true, "{setup}");
    assert!(setup["document"]["vault_id"].is_string());
    assert_eq!(
        ui.run(&["setup"], None)["ok"],
        false,
        "second setup must refuse"
    );

    // A locked session refuses listing as well as reading and writing.
    let (status, body) = ui.http("POST", "/api/lock", &[("Authorization", &auth)], Some("{}"));
    assert_eq!(status, 200, "{body}");
    let locked_list = ui.run(&["secret", "list"], None);
    assert_eq!(locked_list["ok"], false);
    assert_eq!(locked_list["exit"], 1);
    assert!(
        locked_list["stderr"]
            .as_str()
            .unwrap()
            .contains("vault is locked"),
        "{locked_list}"
    );
    let (status, body) = ui.http(
        "POST",
        "/api/unlock",
        &[("Authorization", &auth)],
        Some(&serde_json::json!({"password": PASS}).to_string()),
    );
    assert_eq!(status, 200, "{body}");

    // Preview reads names without touching the vault and accepts stdin.
    let preview_env = ui.dir.join("preview.env");
    fs::write(&preview_env, "PREVIEW_B=2\nPREVIEW_A=1\n").unwrap();
    let preview = ui.invoke_ok(
        &["import", "--preview", preview_env.to_str().unwrap()],
        None,
    );
    assert_eq!(preview["document"]["preview"], true);
    assert_eq!(preview["document"]["count"], 2);
    assert!(!preview.to_string().contains("PREVIEW_B=2"));
    let preview_stdin = ui.invoke(serde_json::json!({
        "args": ["import", "--preview", "--stdin"],
        "stdin": "PREVIEW_B=2\nPREVIEW_A=1\n",
    }));
    assert_eq!(preview_stdin["ok"], true, "{preview_stdin}");
    assert_eq!(preview_stdin["document"]["source"], "env:stdin");

    // Every CLI operation the UI offers.
    assert_eq!(
        ui.invoke_ok(&["secret", "set", "K"], Some("value-8b7d2f4a"))["document"]["version"],
        1
    );
    assert_eq!(
        ui.invoke_ok(&["secret", "get", "K"], None)["document"]["value"],
        "value-8b7d2f4a"
    );
    let list = ui.invoke_ok(&["secret", "list"], None);
    assert_eq!(list["document"]["secrets"][0]["name"], "K");
    assert!(
        !list.to_string().contains("value-8b7d2f4a"),
        "a listing leaked the value: {list}"
    );

    let env_path = ui.dir.join("app.env");
    fs::write(&env_path, "DATABASE_URL=postgres://x\nAPI_KEY=k\n").unwrap();
    let imported = ui.invoke_ok(&["import", env_path.to_str().unwrap()], None);
    assert_eq!(imported["document"]["imported"], 2);

    assert_eq!(ui.invoke_ok(&["agent", "add", "other"], None)["ok"], true);
    let agents = ui.invoke_ok(&["agent", "list"], None);
    let names: Vec<&str> = agents["document"]["agents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"cursor") && names.contains(&"other"));

    let share = ui.invoke_ok(
        &[
            "share", "K", "--with", "cursor", "--for", "5m", "--uses", "2",
        ],
        None,
    );
    let token = share["document"]["token"].as_str().unwrap().to_string();
    assert!(std::path::Path::new(&token).is_file());

    // Token metadata is a CLI read model and never carries the secret value.
    let tokens = ui.invoke_ok(&["token", "list"], None);
    assert!(
        tokens["document"]["tokens"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["path"] == token),
        "{tokens}"
    );
    assert!(!tokens.to_string().contains("value-8b7d2f4a"));
    let inspected = ui.invoke_ok(&["token", "inspect", &token], None);
    assert_eq!(inspected["document"]["token"]["agent"], "cursor");
    assert_eq!(inspected["document"]["token"]["remaining_uses"], 2);
    assert!(!inspected.to_string().contains("value-8b7d2f4a"));

    // Run delivers the token's secret to a child command and spends one use.
    let ran = ui.invoke_ok(&["run", "--token", &token, "--", "true"], None);
    assert_eq!(ran["exit"], 0);
    assert!(std::path::Path::new(&token).is_file());

    // Team is offered so the CLI can explain why it is not in this release.
    let team = ui.run(&["team", "list"], None);
    assert_eq!(team["ok"], false);
    assert!(
        team["stderr"]
            .as_str()
            .unwrap()
            .contains("not in this release"),
        "{team}"
    );

    // A refusal is data: a share for an agent that does not exist.
    let refused = ui.run(&["share", "K", "--with", "nobody"], None);
    assert_eq!(refused["ok"], false);
    assert!(refused["exit"].as_i64().unwrap() != 0);
    assert!(
        refused["stderr"]
            .as_str()
            .unwrap()
            .contains("does not exist"),
        "{refused}"
    );

    let revoked = ui.invoke_ok(&["revoke", &token], None);
    assert_eq!(revoked["ok"], true);
    assert!(!std::path::Path::new(&token).exists());

    let swept = ui.invoke_ok(&["sweep"], None);
    assert!(swept["document"]["ran_at"].is_u64());

    let status = ui.invoke_ok(&["status"], None);
    assert_eq!(status["document"]["secrets"], 3);

    // The allowlist refuses shapes the page never sends.
    let malformed = ui.run(&["run", "--token", "/tmp/x", "env"], None);
    assert_eq!(malformed["ok"], false);
    assert_eq!(malformed["exit"], 2);
    assert!(
        malformed["stderr"]
            .as_str()
            .unwrap()
            .contains("not offered in the UI")
    );

    // Removing a secret through the UI.
    let removed = ui.invoke_ok(&["secret", "rm", "K"], None);
    assert_eq!(removed["document"]["versions_removed"], 1);
    let gone = ui.run(&["secret", "get", "K"], None);
    assert_eq!(gone["ok"], false);
    assert!(
        gone["stderr"]
            .as_str()
            .unwrap()
            .contains("no secret named 'K'"),
        "{gone}"
    );

    // Reset accepts only the typed phrase and never --yes through the page.
    let yes = ui.run(&["setup", "--reset", "--yes"], None);
    assert_eq!(yes["ok"], false);
    assert_eq!(yes["exit"], 2);
    let wrong = ui.invoke(serde_json::json!({
        "args": ["setup", "--reset", "--confirm", "wrong"]
    }));
    assert_eq!(wrong["ok"], false, "{wrong}");
    assert_eq!(wrong["exit"], 2);
    assert!(
        wrong["stderr"]
            .as_str()
            .unwrap()
            .contains("not offered in the UI"),
        "{wrong}"
    );
    let reset = ui.invoke(serde_json::json!({
        "args": ["setup", "--reset", "--confirm", "reset"]
    }));
    assert_eq!(reset["ok"], true, "{reset}");
    assert_eq!(reset["document"]["reset_complete"], true, "{reset}");
    assert!(reset["document"]["vault_id"].is_null(), "{reset}");
    let status = ui.run(&["status"], None);
    assert_eq!(status["ok"], false, "{status}");
    assert!(
        status["stderr"].as_str().unwrap().contains("not set up"),
        "{status}"
    );
    // The same service offers setup again after the reset.
    let setup = ui.invoke(serde_json::json!({
        "args": ["setup", "--agent", "cursor"],
        "password": PASS,
    }));
    assert_eq!(setup["ok"], true, "{setup}");
    let status = ui.invoke_ok(&["status"], None);
    assert_eq!(status["document"]["secrets"], 0);
}

#[test]
fn foreign_host_and_origin_are_refused_exactly() {
    let ui = Ui::start();
    let port = ui.addr.split(':').nth(1).unwrap().to_string();
    let auth = format!("Bearer {}", ui.token);

    // A DNS-rebinding host is refused before any route runs.
    let mut stream = TcpStream::connect(&ui.addr).expect("connect ui");
    write!(
        stream,
        "GET / HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    assert!(raw.starts_with("HTTP/1.1 403"), "{raw}");

    // A missing Host header is refused too.
    let mut stream = TcpStream::connect(&ui.addr).expect("connect ui");
    write!(stream, "GET / HTTP/1.1\r\nConnection: close\r\n\r\n").unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    assert!(raw.starts_with("HTTP/1.1 403"), "{raw}");

    // The exact loopback origin is accepted; another port is refused.
    let exact = format!("http://127.0.0.1:{port}");
    let (status, body) = ui.http(
        "POST",
        "/api/invoke",
        &[("Authorization", &auth), ("Origin", &exact)],
        Some(r#"{"args":["status"]}"#),
    );
    assert_eq!(status, 200, "{body}");

    let wrong = format!("http://127.0.0.1:{}", port.parse::<u16>().unwrap() + 1);
    let (status, body) = ui.http(
        "POST",
        "/api/invoke",
        &[("Authorization", &auth), ("Origin", &wrong)],
        Some(r#"{"args":["status"]}"#),
    );
    assert_eq!(status, 403, "{body}");

    // The Personal service serves only the Personal page.
    let (status, page) = ui.http("GET", "/", &[], None);
    assert_eq!(status, 200);
    assert!(
        page.contains("Keyspout") && page.contains("/assets/app.js"),
        "the Personal React page is served"
    );
    assert!(
        !page.contains("Protected Keyspout app"),
        "the Personal service must not serve a Protected page"
    );
    let (status, js) = ui.http("GET", "/assets/app.js", &[], None);
    assert_eq!(status, 200);
    assert!(js.contains("Keyspout"), "the app script is served");
    let (status, css) = ui.http("GET", "/assets/app.css", &[], None);
    assert_eq!(status, 200);
    assert!(!css.is_empty(), "the app stylesheet is served");
}

#[test]
fn the_page_sends_a_csp_header_and_an_oversized_body_is_refused() {
    let ui = Ui::start();
    let mut stream = TcpStream::connect(&ui.addr).expect("connect ui");
    write!(
        stream,
        "GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        ui.addr
    )
    .unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (head, _) = raw.split_once("\r\n\r\n").expect("page response");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(
        head.contains("Content-Security-Policy: default-src 'none'"),
        "the page must carry a CSP header: {head}"
    );
    assert!(
        head.contains("script-src 'self'; style-src 'self' 'unsafe-inline'"),
        "the Personal page allows only its own script: {head}"
    );
    assert!(
        !head.contains("script-src 'unsafe-inline'"),
        "the Personal page must not allow inline script: {head}"
    );

    let mut stream = TcpStream::connect(&ui.addr).expect("connect ui");
    write!(
        stream,
        "POST /api/invoke HTTP/1.1\r\nHost: {}\r\nContent-Length: 300000\r\nConnection: close\r\n\r\n",
        ui.addr
    )
    .unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    assert!(
        raw.starts_with("HTTP/1.1 413"),
        "an oversized body must be refused with 413: {raw}"
    );
}
