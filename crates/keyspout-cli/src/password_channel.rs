//! The one-way inherited-descriptor password channel between the local UI
//! service and the CLI child it spawns.
//!
//! The service never puts the vault password in `argv`, the child
//! environment, `stdin`, a file or a log line. It creates an anonymous
//! socket pair, passes the child end as descriptor 3 across `exec`, marks it
//! by name only (`KSP_UI_PASSWORD_FD=3`), writes the password and closes the
//! parent end. The child reads one line to EOF at startup, closes descriptor
//! 3 and removes the marker from its own environment before it spawns any
//! descendant.
//!
//! Direct terminal use keeps `/dev/tty`; Protected review, approval and
//! denial accept this channel only because the account-local UI service
//! needs it to deliver the password the person entered into the page. The
//! channel grants no privilege: whoever spawns `ksp` already controls its
//! descriptors and environment.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};
use std::sync::{Mutex, OnceLock};

use zeroize::Zeroizing;

/// Environment variable naming the descriptor that carries the password.
/// Its value is the descriptor number, never the password.
pub const ENV_FD: &str = "KSP_UI_PASSWORD_FD";

/// The one descriptor number the channel uses.
pub const PASSWORD_FD: RawFd = 3;

/// Upper bound for one password read from the descriptor.
const MAX_PASSWORD: usize = 4096;

static UI_PASSWORD: OnceLock<Mutex<Option<Zeroizing<String>>>> = OnceLock::new();

/// Read and store the password when this process was started by the UI
/// service, then clear the marker so descendants cannot inherit it.
///
/// Call once at process start before any other thread or child is created.
pub fn init() {
    let Ok(marker) = std::env::var(ENV_FD) else {
        return;
    };
    // SAFETY: `main` calls this before any child is spawned and before any
    // other thread exists, so no concurrent environment read can occur.
    unsafe {
        std::env::remove_var(ENV_FD);
    }
    if marker != PASSWORD_FD.to_string() {
        return;
    }
    // SAFETY: the parent passed descriptor 3 as our inherited read end; this
    // process owns it and `File` closes it on drop.
    let mut file = unsafe { File::from_raw_fd(PASSWORD_FD) };
    let mut buf = Zeroizing::new(Vec::<u8>::with_capacity(64));
    let mut chunk = [0u8; 128];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() + n > MAX_PASSWORD {
                    buf.clear();
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                buf.clear();
                break;
            }
        }
    }
    // Closing the inherited descriptor before any child can inherit it.
    drop(file);
    while buf.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
        buf.pop();
    }
    if buf.is_empty() {
        return;
    }
    let Ok(text) = String::from_utf8(buf.to_vec()) else {
        return;
    };
    if text.is_empty() {
        return;
    }
    let cell = UI_PASSWORD.get_or_init(|| Mutex::new(None));
    if let Ok(mut slot) = cell.lock() {
        *slot = Some(Zeroizing::new(text));
    }
}

/// Return the UI-supplied password when this process was spawned by the UI
/// service, or `None` for a direct CLI invocation.
pub fn take_ui_password() -> Option<Zeroizing<String>> {
    let cell = UI_PASSWORD.get()?;
    let slot = cell.lock().ok()?;
    slot.as_ref().map(|p| Zeroizing::new(p.to_string()))
}

/// Spawn the child, delivering `password` over the inherited descriptor when
/// one is given.
pub fn spawn(cmd: &mut Command, password: Option<&str>) -> io::Result<Child> {
    let Some(password) = password else {
        return cmd.spawn();
    };
    let (mut writer, reader) = UnixStream::pair()?;
    set_cloexec(reader.as_raw_fd(), true)?;
    set_cloexec(writer.as_raw_fd(), true)?;
    let reader_fd = reader.as_raw_fd();
    cmd.env(ENV_FD, PASSWORD_FD.to_string());
    // SAFETY: the closure runs after fork in the child and captures only a
    // descriptor number; `dup2` and `fcntl` are async-signal-safe.
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(reader_fd, PASSWORD_FD) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(PASSWORD_FD, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = cmd.spawn();
    // The parent must close its copy of the child end so the child sees EOF
    // after the password, and the write end goes with it.
    drop(reader);
    if let Ok(child) = child {
        let _ = writer.write_all(password.as_bytes());
        let _ = writer.write_all(b"\n");
        drop(writer);
        Ok(child)
    } else {
        drop(writer);
        child
    }
}

fn set_cloexec(fd: RawFd, on: bool) -> io::Result<()> {
    let flags = if on { libc::FD_CLOEXEC } else { 0 };
    // SAFETY: fcntl only inspects or sets flags on this process's descriptor.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;

    #[test]
    fn the_fd_channel_delivers_the_password_without_argv_or_environment() {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg(concat!(
                "IFS= read -r pw <&3\n",
                "printf 'PW:%s\\n' \"$pw\"\n",
                "if env | grep -qF \"$pw\"; then echo ENV-LEAK; else echo ENV-CLEAN; fi\n",
                "if ps -o args= -p $$ | grep -qF \"$pw\"; then echo ARGS-LEAK; else echo ARGS-CLEAN; fi\n",
                "if env | grep -q '^KSP_UI_PASSWORD_FD='; then echo MARKER; else echo NO-MARKER; fi\n",
            ))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = spawn(&mut cmd, Some("correct horse battery staple")).expect("spawn");
        let out = child.wait_with_output().expect("wait");
        assert!(out.status.success(), "{:?}", out.status);
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("PW:correct horse battery staple"), "{text}");
        assert!(text.contains("ENV-CLEAN"), "{text}");
        assert!(text.contains("ARGS-CLEAN"), "{text}");
        assert!(text.contains("MARKER"), "{text}");
    }

    #[test]
    fn no_password_spawns_no_marker() {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg("env | grep -c KSP_UI_PASSWORD_FD || true")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = spawn(&mut cmd, None).expect("spawn");
        let out = child.wait_with_output().expect("wait");
        let text = String::from_utf8_lossy(&out.stdout);
        assert_eq!(text.trim(), "0", "{text}");
    }
}
