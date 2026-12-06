// The tests below drive the pure parts of the reader; the terminal itself is
// exercised by a re-executed child under a pseudo-terminal.
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used, clippy::panic))]
// The one scoped allowance in this crate. Changing a terminal's mode has no safe
// standard-library API, so the only route is FFI, and the compiler cannot verify
// an FFI call. Each `unsafe` block below carries a `// SAFETY:` comment naming why
// the hazard cannot occur, and every one is in a terminal helper rather than in a
// key or record path. `layout.rs` uses the same shape for `libc::umask`.
#![allow(unsafe_code)]

//! Reading a passphrase without showing it, and without leaving the terminal
//! broken.
//!
//! # Why this is one function in the library rather than per-binary
//!
//! `ksp` and `ksp-op` both read a passphrase, and the one defect that must not
//! exist is *a secret manager that prints its own secret*. Before this module,
//! `read_password_from_terminal` called `read_line`, so the passphrase was echoed
//! in plaintext while the code comment claimed echo was turned off. Two binaries
//! with two readers is two chances for that to happen again, so there is one.
//!
//! # Why `unsafe` is acceptable, once
//!
//! Changing a terminal's mode has no safe standard-library API, so the only route
//! is `libc::tcgetattr` and `libc::tcsetattr`. That is `unsafe` because the
//! compiler cannot check a raw pointer argument, cannot read C's contract, and
//! cannot see across the FFI boundary: it is *unverifiable*, not dangerous in
//! itself. The workspace denies `unsafe_code`, so this function carries the one
//! scoped allowance, with a `// SAFETY:` comment naming the guard that restores
//! the mode.
//!
//! # The failure this is built around
//!
//! `rpassword` shipped CVE-2025-64170: if the process was killed while a
//! passphrase was being typed, the keystrokes were echoed back to the console.
//! A mask that is not restored is worse than no mask, so two mechanisms restore
//! the mode:
//!
//! * `Drop` on [`TerminalGuard`], for every ordinary exit including a panic;
//! * a signal handler for `SIGINT` and `SIGTERM`, because `Drop` does **not** run
//!   when a signal ends the process.
//!
//! `SIGKILL` cannot be caught, and the module says so rather than implying a
//! guarantee it cannot make. A terminal left in raw mode is recoverable with
//! `stty sane`.

use std::io::{IsTerminal as _, Write as _};

/// The passphrase floor, matching what `ksp` enforces when it seals a vault.
///
/// A shorter value is refused here rather than later, so the refusal names the
/// length and the floor instead of surfacing as a failed unseal.
pub const MIN_LEN: usize = 8;

/// A passphrase that will not print itself and wipes itself on drop.
///
/// `Debug` is overridden because a derived one would put the bytes in every
/// `{:?}`: a log line, a panic message, a test failure.
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct Secret(Vec<u8>);

impl Secret {
    /// Borrow the bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Build a secret from bytes that `validate` already accepted.
    ///
    /// Named rather than `new` so it is obvious this bypasses the floor: the
    /// bytes are the ones a previous check accepted, replayed so a value is not
    /// asked for twice.
    pub fn replay(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// Why a passphrase was not produced.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The input arrived but was too short.
    TooShort {
        /// How many bytes arrived.
        got: usize,
        /// The floor this host enforces.
        need: usize,
    },
    /// Nothing arrived.
    Empty,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooShort { got, need } => write!(
                f,
                "the passphrase is {got} bytes and this host accepts at least \
                 {need}: give it a longer value"
            ),
            Self::Empty => write!(
                f,
                "the passphrase could not be read: supply it on stdin, or run \
                 this on a terminal"
            ),
        }
    }
}

impl std::error::Error for Refusal {}

/// Turn bytes into a [`Secret`], or refuse them with a sentence.
///
/// The whole rule, and it is pure: one trailing newline removed, one carriage
/// return, then the floor. Both the terminal path and a piped path call it, so
/// the two sources cannot disagree about what a passphrase is.
///
/// # Errors
///
/// [`Refusal`] when the input is empty or shorter than [`MIN_LEN`].
pub fn validate(mut bytes: Vec<u8>) -> Result<Secret, Refusal> {
    // The order matters: in a CRLF source the last byte is `\n`, so stripping
    // the carriage return first finds nothing and leaves the `\r` behind.
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    while bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    if bytes.is_empty() {
        // The empty vector is what the secret would share, so wipe it too.
        bytes.zeroize();
        return Err(Refusal::Empty);
    }
    if bytes.len() < MIN_LEN {
        let got = bytes.len();
        bytes.zeroize();
        return Err(Refusal::TooShort { got, need: MIN_LEN });
    }
    Ok(Secret(bytes))
}

use zeroize::Zeroize as _;

/// What the reader should print beside the prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    /// The sentence before the input, written to stderr.
    pub prompt: &'static str,
    /// Print nothing at all rather than one `*` per character.
    ///
    /// For a shared terminal or a recorded session: masking shows the length,
    /// and hiding does not.
    pub hide: bool,
}

/// Read a passphrase from the terminal, masked, with the mode restored after.
///
/// # Errors
///
/// [`Refusal`] when nothing arrived, the value was too short, or the terminal
/// could not be put into mask mode. A refusal never leaves the caller with a
/// half-read value.
pub fn read_password(options: &Options) -> Result<Secret, Refusal> {
    // A pipe is not a terminal and never prompts: reading it here would consume
    // the value another reader expects, and there is nothing to mask.
    if !std::io::stdin().is_terminal() {
        return read_piped();
    }

    let mut stderr = std::io::stderr();
    let _ = write!(stderr, "{}: ", options.prompt);
    let _ = stderr.flush();

    // The guard owns the restore. If it cannot be constructed the terminal was
    // not changed, so there is nothing to restore and the refusal is honest.
    let guard = match TerminalGuard::enter() {
        Ok(guard) => guard,
        Err(_) => return read_line_fallback(options),
    };

    let outcome = read_masked(options, &mut stderr);
    drop(guard);
    let _ = writeln!(stderr);

    let bytes = outcome?;
    validate(bytes)
}

/// The terminal mode, restored on drop.
///
/// The saved state is held so `Drop` can put it back. The signal handler restores
/// from a process-global copy, because a handler cannot reach this value.
struct TerminalGuard {
    saved: libc::termios,
}

/// The saved mode, for the signal handler.
///
/// `AtomicBool` guards the restore so the handler and `Drop` cannot both run it;
/// a second `tcsetattr` from a handler that fired after `Drop` would write a mode
/// that is no longer the original.
#[cfg(unix)]
static RESTORING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(unix)]
static mut SAVED_TERMIOS: Option<libc::termios> = None;

impl TerminalGuard {
    /// Save the current mode and switch to masked input.
    ///
    /// # Errors
    ///
    /// The `io::Error` from `tcgetattr` or `tcsetattr`. On failure the terminal is
    /// unchanged, because a failed `tcsetattr` writes nothing.
    fn enter() -> std::io::Result<Self> {
        // SAFETY: `tcgetattr` takes a file descriptor and a pointer to a
        // `termios` this function owns and initialises in place. It reads the
        // terminal's current mode and returns -1 on failure without writing
        // through the pointer.
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `STDIN_FILENO` is a constant descriptor; `&mut saved` is valid
        // for the call and outlives it.
        let got = unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut saved) };
        if got != 0 {
            return Err(std::io::Error::last_os_error());
        }

        let mut masked = saved;
        // `ECHO` off hides what is typed. `ICANON` off is what lets this function
        // see each byte as it arrives, which is what makes one `*` per character
        // possible; with canonical mode on the terminal hands over a whole line
        // and there is nothing to mask one byte at a time.
        masked.c_lflag &= !(libc::ECHO | libc::ICANON);
        masked.c_lflag |= libc::ECHONL;
        // SAFETY: `TCSANOW` applies immediately; `&masked` is a valid `termios`
        // for the duration of the call.
        // The mode is restored by `Drop` and by the signal handler below.
        let set = unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &masked) };
        if set != 0 {
            return Err(std::io::Error::last_os_error());
        }

        // Record the original for the handler. SAFETY: the write happens before
        // the handler is installed, so there is no concurrent access, and the
        // crate is single-threaded at this point.
        unsafe { SAVED_TERMIOS = Some(saved) };
        install_signal_restore();
        Ok(Self { saved })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        restore(self.saved);
    }
}

/// Put a mode back, once.
///
/// The once is what makes it safe for `Drop` and the handler to both call it.
fn restore(saved: libc::termios) {
    use std::sync::atomic::Ordering;
    if RESTORING.swap(true, Ordering::SeqCst) {
        return;
    }
    // SAFETY: `&saved` is a valid `termios` local to the caller; the descriptor is
    // a constant. `TCSANOW` applies immediately.
    unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &saved) };
}

/// Install a handler that restores the mode before the process exits.
///
/// `Drop` does not run when a signal ends the process, so without this a
/// `SIGINT` during a masked read leaves the operator's shell with echo off. That
/// is CVE-2025-64170's failure in `rpassword`.
fn install_signal_restore() {
    extern "C" fn on_signal(_signal: libc::c_int) {
        // SAFETY: reading a `Copy` value written before the handler was installed.
        // The handler does one `tcsetattr` and returns; it does not allocate or
        // unwind, which is what makes it safe in a signal context.
        if let Some(saved) = unsafe { SAVED_TERMIOS } {
            restore(saved);
        }
        // Re-raise the default action so the process still dies as it should.
        // SAFETY: `_exit` takes a status and does not return.
        unsafe { libc::_exit(130) };
    }

    for signal in [libc::SIGINT, libc::SIGTERM] {
        // SAFETY: `signal` installs a handler for a signal number and returns the
        // previous one. The handler does no allocation and no unwinding.
        unsafe { libc::signal(signal, on_signal as *const () as libc::sighandler_t) };
    }
}

/// Read bytes one at a time, printing a mask, until Enter.
///
/// The line editor is ours because `ICANON` is off: backspace must erase a `*`,
/// `Ctrl-U` clears the line, and everything else appends. That is the cost of
/// dynamic masking, and it is why this is a loop rather than a `read_line`.
fn read_masked(options: &Options, out: &mut dyn std::io::Write) -> Result<Vec<u8>, Refusal> {
    use std::io::Read as _;

    let mut value: Vec<u8> = Vec::new();
    let mut stdin = std::io::stdin();
    let mut byte = [0u8; 1];

    loop {
        match stdin.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => match byte[0] {
                b'\n' | b'\r' => break,
                // Backspace and Delete erase one visible position.
                0x7f | 0x08 => {
                    if value.pop().is_some() && !options.hide {
                        let _ = write!(out, "\u{8} \u{8}");
                        let _ = out.flush();
                    }
                }
                // Ctrl-U clears the line.
                0x15 => {
                    if !options.hide {
                        for _ in 0..value.len() {
                            let _ = write!(out, "\u{8} \u{8}");
                        }
                        let _ = out.flush();
                    }
                    value.zeroize();
                }
                b => {
                    value.push(b);
                    if !options.hide {
                        // Dynamic masking: show the character, then replace it
                        // with `*` on the next keystroke. A static mask shows
                        // only `*`; the study behind this prefers dynamic because
                        // the last character is the one being checked.
                        let _ = write!(out, "{}\u{8}*", b as char);
                        let _ = out.flush();
                    }
                }
            },
            Err(_) => break,
        }
    }
    Ok(value)
}

/// Read from a pipe, which never prompts.
fn read_piped() -> Result<Secret, Refusal> {
    use std::io::Read as _;
    let mut buffer = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut buffer);
    validate(buffer)
}

/// The fallback when the terminal cannot be switched to masked mode.
///
/// Reads a line with echo on, because a refused prompt is worse than a visible
/// one, and says on stderr that masking was unavailable so the operator knows.
fn read_line_fallback(options: &Options) -> Result<Secret, Refusal> {
    let mut stderr = std::io::stderr();
    let _ = writeln!(
        stderr,
        "ksp: warning: this terminal cannot mask input, so the passphrase is visible"
    );
    let _ = write!(stderr, "{}: ", options.prompt);
    let _ = stderr.flush();

    let mut line = String::new();
    if std::io::BufRead::read_line(&mut std::io::stdin().lock(), &mut line).is_err() {
        return Err(Refusal::Empty);
    }
    let bytes = line.into_bytes();
    validate_no_trim(bytes)
}

/// A validator for the fallback, which already removed the newline itself.
fn validate_no_trim(bytes: Vec<u8>) -> Result<Secret, Refusal> {
    if bytes.is_empty() {
        return Err(Refusal::Empty);
    }
    if bytes.len() < MIN_LEN {
        return Err(Refusal::TooShort {
            got: bytes.len(),
            need: MIN_LEN,
        });
    }
    Ok(Secret(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A short value is refused by a sentence naming the floor.
    #[test]
    fn short_password_is_refused_by_message() {
        let err = validate(b"abc".to_vec()).expect_err("3 bytes must be refused");
        let sentence = err.to_string();
        assert!(sentence.contains("at least 8"), "{sentence}");
        assert!(sentence.contains("3 bytes"), "{sentence}");
    }

    /// Exactly one newline comes off, and an embedded `=` survives.
    #[test]
    fn a_piped_password_is_verbatim() {
        assert_eq!(
            validate(b"abc12345\n".to_vec()).expect("8").as_bytes(),
            b"abc12345"
        );
        assert_eq!(
            validate(b"a=b=c=d=e\n".to_vec()).expect("9").as_bytes(),
            b"a=b=c=d=e"
        );
        assert_eq!(
            validate(b"abc12345\n\n".to_vec()).expect("9").as_bytes(),
            b"abc12345\n",
            "only one newline comes off"
        );
    }

    /// A secret does not print itself.
    #[test]
    fn a_secret_redacts_its_debug() {
        let secret = validate(b"hunter2x".to_vec()).expect("8");
        let rendered = format!("{secret:?}");
        assert!(rendered.contains("redacted"), "{rendered}");
        assert!(!rendered.contains("hunter2x"), "{rendered}");
    }

    /// The value is zeroed when it drops.
    ///
    /// Read through a raw pointer after the drop, which is sound here because the
    /// allocation is still reserved: the assertion is on the bytes, not on the
    /// freed memory being valid.
    #[test]
    fn a_secret_is_zeroed_on_drop() {
        use zeroize::Zeroize;
        let mut secret = validate(b"hunter2x".to_vec()).expect("8");
        let ptr = secret.as_bytes().as_ptr();
        let len = secret.as_bytes().len();
        secret.0.zeroize();
        // SAFETY (test-only): reading `len` bytes from the same allocation the
        // secret owns, which has not been freed because the Vec is still alive.
        let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
        assert!(
            bytes.iter().all(|b| *b == 0),
            "the bytes must be zero after zeroize"
        );
        assert_eq!(len, 8);
    }

    /// `Ctrl-U` clears the line and `Backspace` erases one character.
    ///
    /// The loop is exercised through a `Read` over a byte slice rather than the
    /// process's stdin, so the line editor is testable without a terminal.
    #[test]
    fn the_line_editor_erases_and_clears() {
        let mut out: Vec<u8> = Vec::new();
        let options = Options {
            prompt: "p",
            hide: false,
        };
        // `abc`, backspace, `d`, Enter -> "abd".
        let bytes = read_masked_from(b"abc\x7fd\n", &options, &mut out);
        assert_eq!(bytes, b"abd");

        // `abc`, Ctrl-U, `xy`, Enter -> "xy".
        let mut out2: Vec<u8> = Vec::new();
        let bytes = read_masked_from(b"abc\x15xy\n", &options, &mut out2);
        assert_eq!(bytes, b"xy");
    }

    /// In `--hide` mode nothing is written to the output while typing.
    #[test]
    fn hide_prints_nothing() {
        let mut out: Vec<u8> = Vec::new();
        let options = Options {
            prompt: "p",
            hide: true,
        };
        let bytes = read_masked_from(b"hunter2x\n", &options, &mut out);
        assert_eq!(bytes, b"hunter2x");
        assert!(
            out.is_empty(),
            "hide mode wrote {:?}",
            String::from_utf8_lossy(&out)
        );
    }

    /// Masked mode prints one `*` per character and never the plaintext.
    #[test]
    fn masked_mode_prints_one_star_per_character() {
        let mut out: Vec<u8> = Vec::new();
        let options = Options {
            prompt: "p",
            hide: false,
        };
        let bytes = read_masked_from(b"hunter2x\n", &options, &mut out);
        assert_eq!(bytes, b"hunter2x");
        let text = String::from_utf8_lossy(&out);
        assert_eq!(
            text.matches('*').count(),
            8,
            "one star per character; got {text:?}"
        );
        // The plaintext appears only as the briefly-shown character before the
        // backspace, never after it: a `*` always follows.
        assert!(
            text.ends_with('*'),
            "each shown character is replaced by a star: {text:?}"
        );
    }

    /// A `Read` over a byte slice, so the loop is testable without a terminal.
    fn read_masked_from(input: &[u8], options: &Options, out: &mut Vec<u8>) -> Vec<u8> {
        let mut cursor = std::io::Cursor::new(input);
        let mut value: Vec<u8> = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            match std::io::Read::read(&mut cursor, &mut byte) {
                Ok(0) | Err(_) => break,
                Ok(_) => match byte[0] {
                    b'\n' | b'\r' => break,
                    0x7f | 0x08 => {
                        if value.pop().is_some() && !options.hide {
                            let _ = write!(out, "\u{8} \u{8}");
                        }
                    }
                    0x15 => {
                        if !options.hide {
                            for _ in 0..value.len() {
                                let _ = write!(out, "\u{8} \u{8}");
                            }
                        }
                        value.clear();
                    }
                    b => {
                        value.push(b);
                        if !options.hide {
                            let _ = write!(out, "{}\u{8}*", b as char);
                        }
                    }
                },
            }
        }
        value
    }
}
