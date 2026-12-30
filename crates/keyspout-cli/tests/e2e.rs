//! End-to-end checks of `ksp`: one real binary, one throwaway store.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_ksp");
const PASS: &str = "correct horse battery staple";

static NEXT: AtomicU32 = AtomicU32::new(0);

struct Store {
    dir: PathBuf,
}

impl Store {
    fn new(tag: &str) -> Self {
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "ksp-e2e-{}-{}-{}-{}",
            tag,
            std::process::id(),
            n,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }

    fn home(&self) -> PathBuf {
        self.dir.join("home")
    }

    fn raw(&self, args: &[&str], stdin: Option<&str>) -> (i32, String, String) {
        self.raw_env(args, stdin, Some(PASS), &[])
    }

    fn raw_env(
        &self,
        args: &[&str],
        stdin: Option<&str>,
        passphrase: Option<&str>,
        envs: &[(&str, &str)],
    ) -> (i32, String, String) {
        let mut cmd = Command::new(BIN);
        cmd.args(args)
            .env("KSP_HOME", self.home())
            .env("KSP_PROTECTED_TEST_BUILD", "1")
            .env("KSP_PROTECTED_TEST_ROOT", self.dir.join("protected-root"))
            .env_remove("KSP_PASSPHRASE")
            .env_remove("BW_SESSION")
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(p) = passphrase {
            cmd.env("KSP_PASSPHRASE", p);
        }
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn ksp");
        if let Some(text) = stdin {
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(text.as_bytes())
                .unwrap();
        }
        let out = child.wait_with_output().expect("wait ksp");
        (
            out.status.code().unwrap_or(1),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    }

    fn ok(&self, args: &[&str], stdin: Option<&str>) -> String {
        let (code, stdout, stderr) = self.raw(args, stdin);
        assert_eq!(code, 0, "ksp {args:?} failed: {stderr}");
        stdout
    }

    fn fail(&self, args: &[&str], stdin: Option<&str>) -> String {
        let (code, _stdout, stderr) = self.raw(args, stdin);
        assert_ne!(code, 0, "ksp {args:?} unexpectedly succeeded");
        stderr
    }

    fn setup(&self) {
        self.ok(&["setup", "--agent", "cursor"], None);
    }

    fn env_file(&self, name: &str, text: &str) -> PathBuf {
        let path = self.dir.join(name);
        fs::write(&path, text).unwrap();
        path
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn parse_json(text: &str) -> serde_json::Value {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("not JSON: {e}: {text}"))
}

#[test]
fn setup_import_share_run_and_the_use_is_spent() {
    let s = Store::new("flow");
    s.setup();

    let env = s.env_file(
        "app.env",
        "DATABASE_URL=postgres://localhost/app\nAPI_KEY=\"alpha beta\"\n",
    );
    let out = s.ok(&["--json", "import", env.to_str().unwrap()], None);
    let doc = parse_json(&out);
    assert_eq!(doc["imported"], 2);
    assert_eq!(doc["unchanged"], 0);

    let list = parse_json(&s.ok(&["--json", "secret", "list"], None));
    let names: Vec<&str> = list["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"DATABASE_URL") && names.contains(&"API_KEY"));
    assert!(
        !list.to_string().contains("postgres://"),
        "listing leaked a value"
    );
    assert!(
        !list.to_string().contains("alpha beta"),
        "listing leaked a value"
    );

    assert_eq!(
        s.ok(&["secret", "get", "API_KEY"], None).trim(),
        "alpha beta"
    );

    let share = parse_json(&s.ok(
        &[
            "--json", "share", "API_KEY", "--with", "cursor", "--for", "1h",
        ],
        None,
    ));
    let token = share["token"].as_str().unwrap().to_string();
    assert!(Path::new(&token).is_file());

    let child = s.ok(
        &[
            "run",
            "--token",
            &token,
            "--",
            "sh",
            "-c",
            r#"printf '%s' "$API_KEY""#,
        ],
        None,
    );
    assert_eq!(child, "alpha beta");

    // One use was the default and it is spent: the token file is gone.
    assert!(!Path::new(&token).exists());
    let err = s.fail(&["run", "--token", &token, "--", "true"], None);
    assert!(err.contains("could not read"), "unexpected error: {err}");
}

#[test]
fn importing_again_changes_only_the_value_that_changed() {
    let s = Store::new("idem");
    s.setup();
    let env = s.env_file("a.env", "A=1\nB=2\n");
    let first = parse_json(&s.ok(&["--json", "import", env.to_str().unwrap()], None));
    assert_eq!(first["imported"], 2);

    let again = parse_json(&s.ok(&["--json", "import", env.to_str().unwrap()], None));
    assert_eq!(again["imported"], 0);
    assert_eq!(again["unchanged"], 2);

    fs::write(&env, "A=1\nB=changed\n").unwrap();
    let changed = parse_json(&s.ok(&["--json", "import", env.to_str().unwrap()], None));
    assert_eq!(changed["imported"], 1);
    assert_eq!(changed["unchanged"], 1);
    assert_eq!(s.ok(&["secret", "get", "B"], None).trim(), "changed");
    assert_eq!(
        parse_json(&s.ok(&["--json", "secret", "list"], None))["secrets"][1]["versions"],
        2
    );
}

#[test]
fn share_refuses_without_a_sweep_proof_and_after_it_is_stale() {
    let s = Store::new("proof");
    s.setup();
    s.ok(&["secret", "set", "K"], Some("v\n"));
    let proof = s.home().join("sweeper").join("proof.json");
    let schedule = s.home().join("sweeper").join("schedule.json");

    fs::remove_file(&proof).unwrap();
    let err = s.fail(&["share", "K", "--with", "cursor"], None);
    assert!(err.contains("sweep has not run"), "unexpected: {err}");

    // A proof older than twice the declared interval refuses too.
    fs::write(&proof, r#"{"interval_secs":3600,"ran_at":1,"removed":[]}"#).unwrap();
    let err = s.fail(&["share", "K", "--with", "cursor"], None);
    assert!(err.contains("too old"), "unexpected: {err}");

    // Running the sweep writes a fresh proof and admits the share.
    s.ok(&["sweep"], None);
    s.ok(&["share", "K", "--with", "cursor"], None);
    let _ = schedule;
}

#[test]
fn a_token_addressed_to_one_agent_is_refused_for_another() {
    let s = Store::new("agent");
    s.setup();
    s.ok(&["agent", "add", "other"], None);
    s.ok(&["secret", "set", "K"], Some("v\n"));
    let share = parse_json(&s.ok(&["--json", "share", "K", "--with", "cursor"], None));
    let token = share["token"].as_str().unwrap();

    let err = s.fail(
        &["run", "--token", token, "--agent", "other", "--", "true"],
        None,
    );
    assert!(err.contains("another key"), "unexpected: {err}");
    // The refused run did not spend the use.
    assert_eq!(
        s.ok(
            &[
                "run",
                "--token",
                token,
                "--agent",
                "cursor",
                "--",
                "sh",
                "-c",
                r#"printf %s "$K""#
            ],
            None
        ),
        "v"
    );
}

#[test]
fn an_expired_token_is_refused() {
    let s = Store::new("expiry");
    s.setup();
    s.ok(&["secret", "set", "K"], Some("v\n"));
    s.ok(&["share", "K", "--with", "cursor", "--for", "1s"], None);
    let token = s.home().join("shares").join("K-cursor.ksp");
    // The token is signed, so the only way to an expired valid token is time.
    std::thread::sleep(std::time::Duration::from_secs(2));

    let err = s.fail(
        &["run", "--token", token.to_str().unwrap(), "--", "true"],
        None,
    );
    assert!(err.contains("expired"), "unexpected: {err}");
}

#[test]
fn changing_the_token_header_breaks_the_signature() {
    let s = Store::new("sig");
    s.setup();
    s.ok(&["secret", "set", "K"], Some("v\n"));
    s.ok(&["share", "K", "--with", "cursor", "--for", "1h"], None);
    let token = s.home().join("shares").join("K-cursor.ksp");
    let mut doc: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&token).unwrap()).unwrap();
    doc["header"]["expires_at"] = serde_json::json!(9999999999u64);
    fs::write(&token, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
    let err = s.fail(
        &["run", "--token", token.to_str().unwrap(), "--", "true"],
        None,
    );
    assert!(err.contains("signature"), "unexpected: {err}");
}

#[test]
fn a_changed_name_or_value_does_not_open() {
    let s = Store::new("tamper");
    s.setup();
    s.ok(&["secret", "set", "K"], Some("v\n"));
    let dir = s.home().join("secrets/personal");
    let id_dir = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.is_dir())
        .expect("a record directory");
    let rec = id_dir.join("00000001.rec");
    let mut doc: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&rec).unwrap()).unwrap();
    let first = doc["sealed"]["ct"][0].as_u64().unwrap();
    doc["sealed"]["ct"][0] = serde_json::json!((first + 1) % 256);
    fs::write(&rec, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
    let err = s.fail(&["secret", "get", "K"], None);
    assert!(err.contains("could not be opened"), "unexpected: {err}");
}

#[test]
fn revoke_removes_the_token_and_a_wrong_password_is_refused() {
    let s = Store::new("revoke");
    s.setup();
    s.ok(&["secret", "set", "K"], Some("v\n"));
    let share = parse_json(&s.ok(&["--json", "share", "K", "--with", "cursor"], None));
    let token = share["token"].as_str().unwrap().to_string();
    s.ok(&["revoke", &token], None);
    assert!(!Path::new(&token).exists());
    assert!(
        s.fail(&["run", "--token", &token, "--", "true"], None)
            .contains("could not read")
    );

    let (code, _out, err) = {
        let mut cmd = Command::new(BIN);
        cmd.args(["secret", "get", "K"])
            .env("KSP_HOME", s.home())
            .env("KSP_PROTECTED_TEST_BUILD", "1")
            .env("KSP_PROTECTED_TEST_ROOT", s.dir.join("protected-root"))
            .env("KSP_PASSPHRASE", "wrong password")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let out = cmd.output().unwrap();
        (
            out.status.code().unwrap_or(1),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };
    assert_ne!(code, 0);
    assert!(err.contains("does not open"), "unexpected: {err}");
}

#[test]
fn teams_refuse_by_name() {
    let s = Store::new("refuse");
    s.setup();
    let err = s.fail(&["team", "join", "acme"], None);
    assert!(
        err.contains("not in this release") && err.contains("D6"),
        "unexpected: {err}"
    );
    s.ok(&["secret", "set", "K"], Some("v\n"));
    let err = s.fail(&["share", "K", "--with", "cursor", "--team", "acme"], None);
    assert!(
        err.contains("teams are not in this release"),
        "unexpected: {err}"
    );
}

#[test]
fn names_are_sealed_and_the_old_layout_migrates() {
    let s = Store::new("sealed");
    s.setup();
    s.ok(&["secret", "set", "DATABASE_URL"], Some("pg://x\n"));
    let dir = s.home().join("secrets/personal");
    assert!(
        s.home().join("secrets/names-personal.sealed").is_file(),
        "the sealed name index exists"
    );
    let dirs = |d: &Path| -> Vec<String> {
        fs::read_dir(d)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .map(|p| p.file_name().unwrap().to_string_lossy().to_string())
            .collect()
    };
    let first = dirs(&dir);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].len(), 32, "an opaque id, not the name: {first:?}");
    assert!(first[0].chars().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(first[0], "DATABASE_URL");

    // Without a password and without a terminal, listing refuses.
    let (code, _out, err) = s.raw_env(&["secret", "list"], None, None, &[]);
    assert_ne!(code, 0);
    assert!(
        err.contains("KSP_PASSPHRASE") || err.contains("terminal"),
        "unexpected: {err}"
    );

    // Simulate an old-layout store: directory named after the secret, no index.
    fs::rename(dir.join(&first[0]), dir.join("DATABASE_URL")).unwrap();
    fs::remove_file(s.home().join("secrets/names-personal.sealed")).unwrap();

    let list = parse_json(&s.ok(&["--json", "secret", "list"], None));
    assert_eq!(list["secrets"][0]["name"], "DATABASE_URL");
    let after = dirs(&dir);
    assert_eq!(after.len(), 1);
    assert_ne!(after[0], "DATABASE_URL", "migrated to an opaque id");
    assert!(s.home().join("secrets/names-personal.sealed").is_file());
    assert_eq!(
        s.ok(&["secret", "get", "DATABASE_URL"], None).trim(),
        "pg://x"
    );
}

#[test]
fn bitwarden_import_reads_login_passwords_with_a_session() {
    let s = Store::new("bw");
    s.setup();
    let fake = s.dir.join("fakebw");
    fs::create_dir_all(&fake).unwrap();
    let bw = fake.join("bw");
    fs::write(
        &bw,
        r#"#!/bin/sh
if [ "$1" = list ] && [ "$2" = items ]; then cat "$FAKE_BW_DIR/list.json"; exit 0; fi
if [ "$1" = get ] && [ "$2" = item ]; then
  if [ -f "$FAKE_BW_DIR/$3.json" ]; then cat "$FAKE_BW_DIR/$3.json"; exit 0; fi
  echo 'not found' >&2; exit 1
fi
echo unexpected >&2; exit 1
"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bw, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(
        fake.join("list.json"),
        r#"[{"id":"i1","name":"My App DB","login":{"password":"pw1"}},{"id":"i2","name":"Notes"},{"id":"i3","name":"My App DB","login":{"password":"pw3"}}]"#,
    )
    .unwrap();
    fs::write(fake.join("i2.json"), r#"{"id":"i2","name":"Notes"}"#).unwrap();
    fs::write(
        fake.join("i3.json"),
        r#"{"id":"i3","name":"My App DB","login":{"password":"pw3"}}"#,
    )
    .unwrap();

    let path = format!(
        "{}:{}",
        fake.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let envs = [
        ("PATH", path.as_str()),
        ("FAKE_BW_DIR", fake.to_str().unwrap()),
        ("BW_SESSION", "test-session"),
    ];

    // Without BW_SESSION the command refuses and names the variable.
    let path_only = [
        ("PATH", path.as_str()),
        ("FAKE_BW_DIR", fake.to_str().unwrap()),
    ];
    let (code, _out, err) = s.raw_env(
        &["import", "--from", "bitwarden"],
        None,
        Some(PASS),
        &path_only,
    );
    assert_ne!(code, 0);
    assert!(err.contains("BW_SESSION"), "unexpected: {err}");

    let out = s.raw_env(
        &["--json", "import", "--from", "bitwarden"],
        None,
        Some(PASS),
        &envs,
    );
    assert_eq!(out.0, 0, "{}", out.2);
    let doc = parse_json(&out.1);
    assert_eq!(doc["imported"], 2);
    assert_eq!(doc["unchanged"], 0);
    assert_eq!(doc["skipped"], 1);
    assert_eq!(doc["names"][0], "My_App_DB");
    assert_eq!(doc["names"][1], "My_App_DB_i3");

    assert_eq!(s.ok(&["secret", "get", "My_App_DB"], None).trim(), "pw1");
    let list = parse_json(&s.ok(&["--json", "secret", "list"], None));
    assert_eq!(list["secrets"][0]["source"], "bitwarden:i1");

    let again = s.raw_env(
        &["--json", "import", "--from", "bitwarden"],
        None,
        Some(PASS),
        &envs,
    );
    assert_eq!(again.0, 0, "{}", again.2);
    let doc = parse_json(&again.1);
    assert_eq!(doc["imported"], 0);
    assert_eq!(doc["unchanged"], 2);

    // A list with no passwords at all falls back to `bw get item` per login.
    fs::write(
        fake.join("list.json"),
        r#"[{"id":"i3","name":"My App DB","login":{"username":"u"}}]"#,
    )
    .unwrap();
    let out = s.raw_env(
        &["--json", "import", "--from", "bitwarden"],
        None,
        Some(PASS),
        &envs,
    );
    assert_eq!(out.0, 0, "{}", out.2);
    assert_eq!(parse_json(&out.1)["imported"], 1);

    // A get-item answer that is not a JSON object is a shape mismatch and
    // refused.
    fs::write(fake.join("i3.json"), "[]").unwrap();
    let out = s.raw_env(&["import", "--from", "bitwarden"], None, Some(PASS), &envs);
    assert_ne!(out.0, 0);
    assert!(out.2.contains("not an object"), "unexpected: {}", out.2);

    // A list that is not a JSON array is a shape mismatch and refused.
    fs::write(fake.join("list.json"), "{}").unwrap();
    let out = s.raw_env(&["import", "--from", "bitwarden"], None, Some(PASS), &envs);
    assert_ne!(out.0, 0);
    assert!(out.2.contains("not an array"), "unexpected: {}", out.2);
}

#[test]
fn install_uses_the_os_level_binary_writes_config_and_runs_setup() {
    let s = Store::new("install");

    let (code, stdout, stderr) = s.raw_env(
        &[
            "--json",
            "install",
            "--yes",
            "--agent",
            "build",
            "--interval-secs",
            "120",
        ],
        None,
        Some(PASS),
        &[],
    );
    assert_eq!(code, 0, "install failed: {stderr}");
    let doc = parse_json(&stdout);
    assert_eq!(doc["mode"], "personal");
    assert_eq!(doc["agent"], "build");
    assert_eq!(doc["sweep_interval_secs"], 120);
    assert_eq!(doc["setup_ran"], true);
    assert_eq!(doc["already_set_up"], false);
    assert_eq!(doc["installed_bin"], BIN);
    let config_path = s.home().join("config.json");
    assert_eq!(doc["config"], config_path.to_str().unwrap());

    assert!(
        !s.home().join(".local").join("bin").join("ksp").exists(),
        "install copied the binary into the account's .local/bin"
    );
    assert!(s.home().join("vault.json").is_file());

    let config: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&config_path).unwrap()).unwrap();
    assert_eq!(config["version"], 1);
    assert_eq!(config["mode"], "personal");
    assert_eq!(config["agent"], "build");
    assert_eq!(config["interval_secs"], 120);
    assert_eq!(config["installed_bin"], BIN);
    assert!(
        config["operator_user"]
            .as_str()
            .map(|name| !name.is_empty())
            .unwrap_or(false),
        "config did not record the Operator account: {config}"
    );
    assert!(
        !fs::read_to_string(&config_path).unwrap().contains(PASS),
        "config leaked the vault password"
    );

    // A second install is idempotent and reuses the saved agent and interval.
    let (code, stdout, stderr) = s.raw_env(&["--json", "install", "--yes"], None, Some(PASS), &[]);
    assert_eq!(code, 0, "second install failed: {stderr}");
    let second = parse_json(&stdout);
    assert_eq!(second["already_set_up"], true);
    assert_eq!(second["setup_ran"], false);
    assert_eq!(second["vault_id"], doc["vault_id"]);
    assert_eq!(second["agent"], "build");
    assert_eq!(second["sweep_interval_secs"], 120);
}

#[test]
fn install_without_yes_refuses_when_there_is_no_terminal() {
    let s = Store::new("install-confirm");
    let (code, _stdout, stderr) = s.raw_env(&["install"], None, Some(PASS), &[]);
    assert_ne!(code, 0, "install unexpectedly ran without confirmation");
    assert!(stderr.contains("needs confirmation"), "{stderr}");
    assert!(!s.home().join(".local").join("bin").join("ksp").exists());
    assert!(!s.home().join("config.json").exists());
    assert!(!s.home().join("vault.json").exists());
}

#[test]
fn setup_reset_keeps_the_saved_configuration() {
    let s = Store::new("reset-config");
    s.setup();
    let config_path = s.home().join("config.json");
    let before = fs::read_to_string(&config_path).unwrap();
    assert!(before.contains("\"mode\": \"personal\""), "{before}");
    assert!(before.contains("\"agent\": \"cursor\""), "{before}");

    s.ok(
        &[
            "setup",
            "--reset",
            "--yes",
            "--agent",
            "cursor",
            "--no-scheduler",
        ],
        None,
    );
    let after = fs::read_to_string(&config_path).unwrap();
    assert!(after.contains("\"mode\": \"personal\""), "{after}");
    assert!(after.contains("\"agent\": \"cursor\""), "{after}");
    assert_eq!(after, before, "reset changed the saved configuration");
}

#[test]
fn install_refuses_personal_when_operator_config_says_protected() {
    let s = Store::new("install-protected-config");
    fs::create_dir_all(s.home()).unwrap();
    fs::write(
        s.home().join("config.json"),
        r#"{"version":1,"mode":"protected","role":"operator","operator_user":"myuser"}"#,
    )
    .unwrap();
    let (code, _stdout, stderr) = s.raw_env(&["install", "--yes"], None, Some(PASS), &[]);
    assert_ne!(code, 0, "install unexpectedly created a Personal vault");
    assert!(stderr.contains("last installed Protected mode"), "{stderr}");
    assert!(!s.home().join("vault.json").exists());
}

#[test]
fn install_help_names_the_mode_operator_and_confirmation_flags() {
    let s = Store::new("install-help");
    let help = s.ok(&["install", "--help"], None);
    for needle in [
        "--agent",
        "--interval-secs",
        "--no-scheduler",
        "--operator",
        "--yes",
        "--mode",
        "confirmation",
    ] {
        assert!(
            help.contains(needle),
            "install help missing {needle}: {help}"
        );
    }
}

#[test]
fn setup_refuses_a_second_time() {
    let s = Store::new("twice");
    s.setup();
    let err = s.fail(&["setup"], None);
    assert!(err.contains("already set up"), "unexpected: {err}");
}

#[cfg(target_os = "macos")]
#[test]
fn setup_writes_the_launchd_sweep_job_unless_opted_out() {
    let base = std::env::temp_dir().join(format!(
        "ksp-sched-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let home = base.join("home");
    fs::create_dir_all(&home).unwrap();
    let out = Command::new(BIN)
        .args(["setup", "--agent", "cursor"])
        .env_remove("KSP_HOME")
        .env("HOME", &home)
        .env("KSP_PROTECTED_TEST_BUILD", "1")
        .env("KSP_PROTECTED_TEST_ROOT", base.join("protected-root"))
        .env("KSP_PASSPHRASE", PASS)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let plist = home.join("Library/LaunchAgents/org.keyspout.sweep.plist");
    let text = fs::read_to_string(&plist).expect("plist written");
    assert!(text.contains("org.keyspout.sweep") && text.contains("<string>sweep</string>"));
    assert!(text.contains("<integer>3600</integer>"));

    // --no-scheduler writes no job.
    let home2 = base.join("home2");
    fs::create_dir_all(&home2).unwrap();
    let out = Command::new(BIN)
        .args(["setup", "--agent", "cursor", "--no-scheduler"])
        .env_remove("KSP_HOME")
        .env("HOME", &home2)
        .env("KSP_PROTECTED_TEST_BUILD", "1")
        .env("KSP_PROTECTED_TEST_ROOT", base.join("protected-root"))
        .env("KSP_PASSPHRASE", PASS)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(
        !home2
            .join("Library/LaunchAgents/org.keyspout.sweep.plist")
            .exists()
    );
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn setup_reset_backs_up_verifies_and_leaves_no_vault() {
    let s = Store::new("reset");
    s.setup();
    s.ok(&["secret", "set", "OLD"], Some("keep me\n"));

    // Non-interactive reset needs the explicit confirmation flag.
    let err = s.fail(&["setup", "--reset"], None);
    assert!(err.contains("needs explicit confirmation"), "{err}");
    assert_eq!(s.ok(&["secret", "get", "OLD"], None).trim(), "keep me");

    // A wrong vault password cannot write the backup, so nothing is deleted.
    let (code, _out, err) = {
        let mut cmd = Command::new(BIN);
        cmd.args([
            "setup",
            "--reset",
            "--yes",
            "--agent",
            "cursor",
            "--no-scheduler",
        ])
        .env("KSP_HOME", s.home())
        .env("KSP_PROTECTED_TEST_BUILD", "1")
        .env("KSP_PROTECTED_TEST_ROOT", s.dir.join("protected-root"))
        .env("KSP_PASSPHRASE", "wrong password")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        let out = cmd.output().unwrap();
        (
            out.status.code().unwrap_or(1),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };
    assert_ne!(code, 0, "{err}");
    assert!(
        err.contains("does not open") || err.contains("password"),
        "{err}"
    );
    assert_eq!(s.ok(&["secret", "get", "OLD"], None).trim(), "keep me");

    let out = parse_json(&s.ok(
        &[
            "--json",
            "setup",
            "--reset",
            "--yes",
            "--agent",
            "cursor",
            "--no-scheduler",
        ],
        None,
    ));
    assert_eq!(out["mode"], "personal");
    assert_eq!(out["reset_complete"], true);
    assert!(
        out.get("vault_id").is_none(),
        "reset created a fresh vault: {out}"
    );
    let backup = out["reset_backup"].as_str().unwrap().to_string();
    assert!(backup.contains("backups/reset-"), "{backup}");
    assert!(Path::new(&backup).is_file());
    let archive = fs::read_to_string(&backup).unwrap();
    assert!(archive.contains("ksp-full-backup-v1"));
    assert!(!archive.contains("keep me"), "the backup leaked a value");
    assert!(
        !s.home().join("vault.json").exists(),
        "reset left a vault behind"
    );
    assert!(
        s.home().join("config.json").is_file(),
        "reset removed the saved configuration"
    );
    let old = s.fail(&["secret", "get", "OLD"], None);
    assert!(old.contains("not set up"), "{old}");

    // A separate setup after reset creates a fresh vault without old secrets.
    let fresh = parse_json(&s.ok(&["--json", "setup", "--agent", "cursor"], None));
    assert_eq!(fresh["mode"], "personal");
    assert_eq!(fresh["vault_id"].as_str().unwrap().len(), 32);
    let old = s.fail(&["secret", "get", "OLD"], None);
    assert!(old.contains("no secret named 'OLD'"), "{old}");
}

#[test]
fn setup_reset_refuses_when_no_vault_exists() {
    let s = Store::new("reset-empty");
    let err = s.fail(&["setup", "--reset", "--yes"], None);
    assert!(err.contains("no vault to reset"), "{err}");
    assert!(!s.home().join("vault.json").exists());
    assert!(!s.home().join("config.json").exists());
}

#[test]
fn migrate_and_setup_help_name_the_roles_and_explain_reset() {
    let s = Store::new("help");
    let migrate = s.ok(&["migrate", "--help"], None);
    for needle in [
        "Keyspout app",
        "Operator",
        "myuser",
        "--from",
        "--into",
        "KSP_PASSPHRASE",
        "reads the copy back",
        "source is never modified",
        "setup",
    ] {
        assert!(
            migrate.contains(needle),
            "migrate help missing {needle}: {migrate}"
        );
    }
    for forbidden in [
        "administrator",
        "ordinary",
        "Keyspout user",
        "Operator user",
        "sudo",
        "admin_uid",
        "/Library/Application Support",
    ] {
        assert!(
            !migrate.contains(forbidden),
            "migrate help mentions {forbidden}: {migrate}"
        );
    }

    let setup = s.ok(&["setup", "--help"], None);
    for needle in ["Keyspout app", "Operator", "--reset", "--yes", "back it up"] {
        assert!(
            setup.contains(needle),
            "setup help missing {needle}: {setup}"
        );
    }
    for forbidden in [
        "administrator",
        "ordinary",
        "Keyspout user",
        "Operator user",
    ] {
        assert!(
            !setup.contains(forbidden),
            "setup help mentions {forbidden}: {setup}"
        );
    }
    assert!(
        setup.contains("without reinstalling")
            && !setup.contains("continues to fresh Protected setup"),
        "setup help must describe reset as reset-only in both modes: {setup}"
    );

    let reset = s.ok(&["reset", "--help"], None);
    assert!(
        reset.contains("`ksp setup --reset`"),
        "reset help must point to the reset-only command: {reset}"
    );
}

#[test]
fn token_list_and_inspect_report_metadata_without_the_value() {
    let s = Store::new("token-meta");
    s.setup();
    s.ok(
        &["secret", "set", "APP_KEY"],
        Some("super-secret-value-123\n"),
    );
    s.ok(&["sweep"], None);
    let shared = parse_json(&s.ok(
        &[
            "--json", "share", "APP_KEY", "--with", "cursor", "--for", "1h", "--uses", "2",
        ],
        None,
    ));
    let token_path = shared["token"].as_str().expect("token path").to_string();

    let inspected = s.ok(&["--json", "token", "inspect", &token_path], None);
    assert!(
        !inspected.contains("super-secret-value-123"),
        "inspect leaked the value: {inspected}"
    );
    let doc = parse_json(&inspected);
    assert_eq!(doc["token"]["name"], "APP_KEY");
    assert_eq!(doc["token"]["agent"], "cursor");
    assert_eq!(doc["token"]["uses"], 2);
    assert_eq!(doc["token"]["remaining_uses"], 2);
    assert_eq!(doc["token"]["status"], "active");
    assert_eq!(doc["token"]["valid"], true);
    assert!(doc["token"].get("sealed").is_none());

    let listed = s.ok(&["--json", "token", "list"], None);
    assert!(
        !listed.contains("super-secret-value-123"),
        "list leaked the value: {listed}"
    );
    let list = parse_json(&listed);
    let tokens = list["tokens"].as_array().expect("tokens");
    assert_eq!(tokens.len(), 1);
    assert_eq!(tokens[0]["name"], "APP_KEY");
    assert_eq!(tokens[0]["remaining_uses"], 2);

    // A malformed file is reported as invalid instead of hiding or crashing.
    fs::write(s.home().join("shares").join("zz-bad.ksp"), "not a token").unwrap();
    let list = parse_json(&s.ok(&["--json", "token", "list"], None));
    let tokens = list["tokens"].as_array().expect("tokens");
    assert_eq!(tokens.len(), 2);
    let bad = tokens
        .iter()
        .find(|t| t["valid"] == false)
        .expect("invalid");
    assert_eq!(bad["status"], "invalid");
    let err = s.fail(&["token", "inspect", bad["path"].as_str().unwrap()], None);
    assert!(err.contains("could not inspect"), "unexpected: {err}");
}

#[test]
fn import_preview_reads_names_without_a_vault_and_stdin_imports() {
    let s = Store::new("import-preview");
    let env = s.env_file("preview.env", "B_NAME=two\nA_NAME=\"one value\"\n");
    let (code, stdout, stderr) = s.raw_env(
        &["--json", "import", "--preview", env.to_str().unwrap()],
        None,
        None,
        &[],
    );
    assert_eq!(code, 0, "preview failed without a vault: {stderr}");
    let doc = parse_json(&stdout);
    assert_eq!(doc["preview"], true);
    assert_eq!(doc["count"], 2);
    assert_eq!(doc["names"][0], "A_NAME");
    assert_eq!(doc["names"][1], "B_NAME");
    assert!(
        !stdout.contains("one value"),
        "preview leaked values: {stdout}"
    );

    let text = "B_NAME=two\nA_NAME=\"one value\"\n";
    let (code, stdout, stderr) = s.raw_env(
        &["--json", "import", "--preview", "--stdin"],
        Some(text),
        None,
        &[],
    );
    assert_eq!(code, 0, "stdin preview failed: {stderr}");
    let doc = parse_json(&stdout);
    assert_eq!(doc["source"], "env:stdin");
    assert_eq!(doc["count"], 2);

    // Preview refuses Bitwarden rather than unlocking anything.
    let (code, _stdout, stderr) = s.raw_env(
        &["import", "--preview", "--from", "bitwarden"],
        None,
        None,
        &[],
    );
    assert_ne!(code, 0);
    assert!(stderr.contains("not previewed"), "unexpected: {stderr}");

    s.setup();
    let imported = parse_json(&s.ok(&["--json", "import", "--stdin"], Some(text)));
    assert_eq!(imported["imported"], 2);
    assert_eq!(imported["source"], "env:stdin");
    let list = parse_json(&s.ok(&["--json", "secret", "list"], None));
    let names: Vec<&str> = list["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["A_NAME", "B_NAME"]);

    let err = s.fail(&["import", env.to_str().unwrap(), "--stdin"], None);
    assert!(err.contains("not both"), "unexpected: {err}");
}

#[test]
fn setup_reset_requires_the_typed_phrase_without_yes() {
    let s = Store::new("reset-confirm");
    s.setup();
    s.ok(&["secret", "set", "KEEP_ME"], Some("value\n"));

    let err = s.fail(&["setup", "--reset"], None);
    assert!(err.contains("--confirm reset"), "unexpected: {err}");
    assert!(
        !s.ok(&["--json", "secret", "get", "KEEP_ME"], None)
            .is_empty(),
        "a refused reset must leave the vault intact"
    );

    let err = s.fail(&["setup", "--reset", "--confirm", "wrong"], None);
    assert!(err.contains("not confirmed"), "unexpected: {err}");
    assert!(
        !s.ok(&["--json", "secret", "get", "KEEP_ME"], None)
            .is_empty(),
        "a wrong phrase must leave the vault intact"
    );

    s.ok(&["setup", "--reset", "--confirm", "reset"], None);
    let status = s.fail(&["status"], None);
    assert!(status.contains("not set up"), "{status}");
    let err = s.fail(&["secret", "get", "KEEP_ME"], None);
    assert!(err.contains("not set up"), "{err}");
    s.ok(&["setup", "--agent", "cursor"], None);
    let err = s.fail(&["secret", "get", "KEEP_ME"], None);
    assert!(err.contains("no secret named 'KEEP_ME'"), "{err}");
}

#[test]
fn install_confirm_accepts_only_yes() {
    let s = Store::new("install-confirm");
    let err = s.fail(&["install", "--confirm", "no"], None);
    assert!(err.contains("not confirmed"), "unexpected: {err}");
    let err = s.fail(&["install", "--confirm", "reset"], None);
    assert!(err.contains("not confirmed"), "unexpected: {err}");
}

#[test]
fn reviewed_import_refuses_a_changed_name_before_writing() {
    let s = Store::new("reviewed");
    s.setup();
    let file = s.env_file("review.env", "FIRST=example\nSECOND=example\n");
    let args = ["import", "--reviewed", file.to_str().unwrap()];
    for review in [
        None,
        Some("bad-json"),
        Some(r#"["SECOND","FIRST"]"#),
        Some(r#"["FIRST"]"#),
    ] {
        assert_ne!(s.raw(&args, review).0, 0);
    }
    assert_ne!(s.raw(&["import", "--reviewed", "--stdin"], None).0, 0);
    assert_ne!(s.raw(&["secret", "get", "FIRST"], None).0, 0);
    std::fs::write(&file, "FIRST=later\nSECOND=example\n").unwrap();
    s.ok(&args, Some(r#"["FIRST","SECOND"]"#));
    let first = s.ok(&["--json", "secret", "get", "FIRST"], None);
    assert_eq!(parse_json(&first)["value"], "later");
    let (_, out, err) = s.raw(&["import", "--preview", "--stdin"], Some("private-marker"));
    assert!(!out.contains("private-marker") && !err.contains("private-marker"));
}

#[test]
fn isolated_recipient_needs_only_its_key_and_token() {
    let owner = Store::new("owner-only");
    owner.setup();
    owner.ok(&["secret", "set", "SAMPLE_KEY"], Some("fixture"));
    let doc = parse_json(&owner.ok(
        &[
            "--json",
            "share",
            "SAMPLE_KEY",
            "--with",
            "cursor",
            "--uses",
            "2",
        ],
        None,
    ));
    let token = Path::new(doc["token"].as_str().unwrap());
    owner.ok(
        &[
            "token",
            "inspect",
            token.file_stem().unwrap().to_str().unwrap(),
        ],
        None,
    );
    let agent = Store::new("agent-only");
    let dir = agent.home().join("agents/cursor");
    fs::create_dir_all(&dir).unwrap();
    let copy = agent.home().join("sample.ksp");
    fs::copy(token, &copy).unwrap();
    let args = [
        "run",
        "--token",
        copy.to_str().unwrap(),
        "--agent",
        "cursor",
        "--",
        "/bin/sh",
        "-c",
        "test -n \"$SAMPLE_KEY\"",
    ];
    assert_ne!(agent.raw_env(&args, None, None, &[]).0, 0);
    fs::copy(
        owner.home().join("agents/cursor/recipient.key"),
        dir.join("recipient.key"),
    )
    .unwrap();
    assert_eq!(agent.raw_env(&args, None, None, &[]).0, 0);
    assert_eq!(agent.raw_env(&args, None, None, &[]).0, 0);
    assert_ne!(agent.raw_env(&args, None, None, &[]).0, 0);
}

#[test]
fn reset_reinstall_requires_confirmation_and_preserves_backup() {
    let s = Store::new("reinstall");
    s.setup();
    s.ok(&["secret", "set", "BEFORE"], Some("sample"));
    assert_ne!(
        s.raw(&["reset", "--reinstall", "--confirm", "no"], None).0,
        0
    );
    s.ok(&["secret", "get", "BEFORE"], None);
    s.ok(&["reset", "--reinstall", "--confirm", "reset"], None);
    s.ok(&["status"], None);
    assert_ne!(s.raw(&["secret", "get", "BEFORE"], None).0, 0);
    assert!(fs::read_dir(s.home().join("backups")).unwrap().count() >= 2);
}

#[test]
fn incomplete_leaf_prints_full_help_without_setup() {
    let s = Store::new("help-leaf");
    for args in [
        vec!["token", "inspect"],
        vec!["secret", "get"],
        vec!["reset"],
    ] {
        let (code, _, err) = s.raw(&args, None);
        assert_eq!(code, 2);
        assert!(err.contains("Usage:") && err.contains("Options:"), "{err}");
    }
    assert!(!s.home().exists());
}

#[test]
fn legacy_key_move_preserves_identity_and_refuses_links() {
    use std::os::unix::fs::symlink;
    let s = Store::new("move-key");
    s.setup();
    let dir = s.home().join("agents/cursor");
    let key = dir.join("recipient.key");
    let old = s.home().join("agents/cursor.key");
    let before = s.ok(&["agent", "list"], None);
    fs::rename(&key, &old).unwrap();
    fs::remove_dir(&dir).unwrap();
    assert_eq!(s.ok(&["agent", "list"], None), before);
    s.ok(&["agent", "migrate-key", "cursor"], None);
    s.ok(&["agent", "migrate-key", "cursor"], None);
    assert!(key.is_file() && !old.exists());
    assert_eq!(s.ok(&["agent", "list"], None), before);
    symlink(&key, &old).unwrap();
    assert_ne!(s.raw(&["agent", "migrate-key", "cursor"], None).0, 0);
    assert!(key.is_file());
}

#[test]
fn changed_share_survives_old_confirmation_and_invalid_path_refusal() {
    let owner = Store::new("revoke-review");
    owner.setup();
    owner.ok(&["secret", "set", "SHARED"], Some("fixture"));
    let args = ["--json", "share", "SHARED", "--with", "cursor"];
    let first = parse_json(&owner.ok(&args, None));
    let path = first["token"].as_str().unwrap();
    let review = parse_json(&owner.ok(&["--json", "token", "inspect", path], None));
    let expected = review["token"]["ephemeral"].as_str().unwrap();
    owner.ok(&args, None);
    owner.fail(&["revoke", path, "--expected-ephemeral", expected], None);
    assert!(Path::new(path).exists());
    let ordinary = owner.env_file("plain", "EXAMPLE=test");
    owner.fail(&["revoke", ordinary.to_str().unwrap()], None);
    assert!(ordinary.exists());
    owner.ok(&["revoke", path], None);
}
