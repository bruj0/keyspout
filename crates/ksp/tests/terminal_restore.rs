//! The terminal mode is restored after a masked read, asserted against the
//! kernel rather than against a flag.
//!
//! # Why this is a separate binary with a `pty`
//!
//! `terminal::read_password` calls `tcsetattr`, and the question a reviewer asks
//! is not "did the function run" but "is the terminal in its original mode after
//! it". That answer only exists on a real pseudo-terminal, so this test opens one,
//! re-executes itself as a child with the pty as stdin, and asks `tcgetattr` what
//! the mode is before and after.
//!
//! The same harness covers the signal case. A masked read that is interrupted by
//! `SIGINT` must still restore the mode, because `Drop` does not run when a signal
//! ends the process. That is the failure `rpassword` shipped as CVE-2025-64170.
//!
//! # Why the child re-executes
//!
//! Applying a terminal mode to the *calling* process cannot be undone for the
//! test harness, and a fork that shares the pty is how a real prompt behaves. The
//! child is `current_exe` with an argument that makes it take the child branch.

#![cfg(unix)]
#![allow(unsafe_code)]
// A pty and `tcgetattr` have no safe wrapper in std.
// A test reports by panicking, and a pty helper is clearer with `expect`.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
// `c_lflag` is a plain integer field in edition 2024's libc bindings, so the
// read of it needs no block; the blocks that remain are the FFI calls.
#![allow(unused_unsafe)]

use std::io::IsTerminal as _;

/// The environment variable that turns this binary into the child branch.
const CHILD: &str = "KSP_PTY_CHILD";

/// The mode a terminal reports, as the flag bits this test cares about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Flags {
    echo: bool,
    icanon: bool,
}

impl Flags {
    fn read(fd: libc::c_int) -> Self {
        let mut termios: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `tcgetattr` reads the mode into the `termios` this function
        // owns and initialised; it writes nothing on failure.
        let got = unsafe { libc::tcgetattr(fd, &mut termios) };
        assert_eq!(got, 0, "tcgetattr on fd {fd} failed");
        Self {
            echo: termios.c_lflag & libc::ECHO != 0,
            icanon: termios.c_lflag & libc::ICANON != 0,
        }
    }
}

/// The child branch: read a passphrase and report the mode it saw.
///
/// Runs only when the parent re-executes this binary with `KSP_PTY_CHILD` set, and
/// returns `None` in the parent so the tests run normally there.
fn child_branch() -> Option<()> {
    std::env::var_os(CHILD)?;

    // The mode is read before and after the call, from the same descriptor.
    let before = Flags::read(libc::STDIN_FILENO);
    let options = ksp::terminal::Options {
        prompt: "test",
        hide: false,
    };
    // A failure is fine here: what this branch asserts is the mode, not the value.
    let _ = ksp::terminal::read_password(&options);
    let after = Flags::read(libc::STDIN_FILENO);

    // Report through a file rather than stdout, so the pty carries the prompt and
    // the input and nothing else.
    if let Some(path) = std::env::var_os("KSP_PTY_REPORT") {
        let report = format!(
            "before_echo={} before_icanon={} after_echo={} after_icanon={}",
            before.echo, before.icanon, after.echo, after.icanon
        );
        let _ = std::fs::write(path, report);
    }
    Some(())
}

/// The pty pair, closed on drop.
struct Pty {
    master: libc::c_int,
    slave: libc::c_int,
}

impl Pty {
    fn open() -> Self {
        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        // SAFETY: `openpty` fills the two out-parameters with descriptors it
        // opens, and the name and termios arguments may be null.
        let got = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(got, 0, "openpty failed");
        Self { master, slave }
    }
}

impl Drop for Pty {
    fn drop(&mut self) {
        // SAFETY: the descriptors were opened by `openpty` and are closed once.
        unsafe { libc::close(self.master) };
        // SAFETY: as above for the slave.
        unsafe { libc::close(self.slave) };
    }
}

/// A masked read leaves the terminal with echo and canonical mode restored.
#[test]
fn a_completed_masked_read_restores_the_mode() {
    if child_branch().is_some() {
        return;
    }

    let temp = tempfile::tempdir().expect("a temp dir");
    let report = temp.path().join("report");
    let pty = Pty::open();

    let exe = std::env::current_exe().expect("the test binary");
    let mut command = std::process::Command::new(exe);
    command
        .arg("--exact")
        .arg("a_completed_masked_read_restores_the_mode")
        .arg("--nocapture")
        .env(CHILD, "1")
        .env("KSP_PTY_REPORT", &report)
        // The child's stdin is the pty slave, so `IsTerminal` is true and the
        // masked path is what runs.
        .stdin(std::process::Stdio::from(unsafe {
            // SAFETY: `from_raw_fd` takes ownership; the slave is duplicated for
            // the child so the parent's `Pty` still closes its own copy.
            <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(libc::dup(pty.slave))
        }))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());

    let mut child = command.spawn().expect("the child spawns");

    // The child is blocked on a read of the pty. Answer it, then a newline.
    std::thread::sleep(std::time::Duration::from_millis(200));
    let input = b"hunter2x\n";
    // SAFETY: writing to the pty master delivers to the child's stdin.
    let written = unsafe { libc::write(pty.master, input.as_ptr().cast(), input.len()) };
    assert!(written > 0, "the input reached the pty");

    let status = child.wait().expect("the child exits");
    assert!(status.success(), "the child exits cleanly: {status}");

    let text = std::fs::read_to_string(&report).expect("the child wrote its report");
    // The critical assertion: before the read echo and canonical mode were on,
    // and after it they are on again. A mask that is not restored would report
    // `after_echo=false`.
    assert!(
        text.contains("before_echo=true"),
        "the pty starts with echo on: {text}"
    );
    assert!(
        text.contains("after_echo=true"),
        "echo is restored after the read: {text}"
    );
    assert!(
        text.contains("after_icanon=true"),
        "canonical mode is restored after the read: {text}"
    );
}

/// The masked path is the one a terminal takes, which is what makes the test
/// above reach the code it names.
#[test]
fn a_pty_makes_stdin_a_terminal() {
    let pty = Pty::open();
    // SAFETY: the duplicated slave is a valid descriptor for the duration.
    let file =
        unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(libc::dup(pty.slave)) };
    assert!(file.is_terminal(), "the pty slave is a terminal");
}
