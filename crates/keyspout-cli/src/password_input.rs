//! Direct `/dev/tty` vault-password input with echo disabled and zeroization.
//!
//! The protected share review and approval commands read the vault password
//! only here. It is never accepted from argv, environment, stdin or a file,
//! and no confirmation word is parsed: successful vault decryption is the
//! approval signal.

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;

use zeroize::Zeroizing;

/// Why a terminal password read did not produce a password.
#[derive(Debug)]
pub enum PasswordFailure {
    /// The operator pressed Ctrl-C or the terminal reached EOF.
    Cancelled,
    /// No terminal was available to prompt on.
    Unavailable(String),
    /// The terminal could not be configured or read.
    Io(String),
}

struct EchoGuard {
    fd: i32,
    original: libc::termios,
}

impl Drop for EchoGuard {
    fn drop(&mut self) {
        // SAFETY: original was produced by tcgetattr on this descriptor.
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
        }
    }
}

fn configure_no_echo(fd: i32) -> Result<EchoGuard, PasswordFailure> {
    // SAFETY: termios is a plain C struct; tcgetattr fills it for fd.
    let mut original: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut original) } != 0 {
        return Err(PasswordFailure::Io(
            "could not read the terminal mode".into(),
        ));
    }
    let mut quiet = original;
    quiet.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ISIG);
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &quiet) } != 0 {
        return Err(PasswordFailure::Io(
            "could not disable terminal echo".into(),
        ));
    }
    Ok(EchoGuard { fd, original })
}

/// Prompt on `/dev/tty` with echo disabled and return one line.
pub fn read_password(prompt: &str) -> Result<Zeroizing<String>, PasswordFailure> {
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|e| PasswordFailure::Unavailable(format!("/dev/tty: {e}")))?;
    let fd = tty.as_raw_fd();
    // SAFETY: isatty only inspects the descriptor.
    if unsafe { libc::isatty(fd) } != 1 {
        return Err(PasswordFailure::Unavailable(
            "/dev/tty is not a terminal".into(),
        ));
    }
    let _guard = configure_no_echo(fd)?;
    tty.write_all(prompt.as_bytes())
        .map_err(|e| PasswordFailure::Io(e.to_string()))?;
    tty.flush()
        .map_err(|e| PasswordFailure::Io(e.to_string()))?;

    let mut buffer = Zeroizing::new(Vec::<u8>::new());
    let mut byte = [0u8; 1];
    loop {
        let read = tty
            .read(&mut byte)
            .map_err(|e| PasswordFailure::Io(e.to_string()))?;
        if read == 0 {
            let _ = tty.write_all(b"\n");
            return Err(PasswordFailure::Cancelled);
        }
        match byte[0] {
            b'\n' | b'\r' => {
                let _ = tty.write_all(b"\n");
                break;
            }
            0x03 => {
                let _ = tty.write_all(b"\n");
                return Err(PasswordFailure::Cancelled);
            }
            0x04 => {
                let _ = tty.write_all(b"\n");
                return Err(PasswordFailure::Cancelled);
            }
            0x7f | 0x08 => {
                buffer.pop();
            }
            other => {
                if buffer.len() < 4096 {
                    buffer.push(other);
                }
            }
        }
    }
    let text = String::from_utf8(buffer.to_vec())
        .map_err(|_| PasswordFailure::Io("the password was not valid UTF-8".into()))?;
    Ok(Zeroizing::new(text))
}
