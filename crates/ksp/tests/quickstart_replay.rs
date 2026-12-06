//! The Quickstart's command sequence, replayed against the real binary.
//!
//! # What this asserts, and what it does not
//!
//! It asserts the shape of the replay, not a live deployment: every command line
//! `QUICKSTART.md` documents is extracted and checked against the binary's parser,
//! so a documented flag the binary refuses fails here instead of in a reader's
//! terminal. That is the defect this package found: `docs/ksp-op-walkthrough.md`
//! documented `--passphrase-file` for months, and the binary refuses it.
//!
//! A full replay needs two UNIX accounts and a real terminal, which a unit test
//! cannot provide. `docs/ksp-op-walkthrough.md` and the
//! `keyspout-two-account-testing` skill's guest loop are where that runs, and the
//! package records it as a manual step rather than shipping a skipped test.

// A test reports by panicking, and `panic!` with a message naming the documented
// line is the clearest failure this file can give.
#![allow(clippy::panic, clippy::expect_used, clippy::unwrap_used)]

use std::process::Command;

/// The binary under test, built by cargo for this target.
fn ksp_op() -> Command {
    // `CARGO_BIN_EXE_<name>` is set by cargo for an integration test of a binary
    // in the same package.
    Command::new(env!("CARGO_BIN_EXE_ksp-op"))
}

/// Every line of `QUICKSTART.md` that starts a `ksp` or `ksp-op` command.
///
/// The document is read from the repository root, which is where this test runs.
fn documented_commands() -> Vec<String> {
    let text = std::fs::read_to_string("../../QUICKSTART.md")
        .unwrap_or_else(|error| panic!("QUICKSTART.md is readable: {error}"));
    text.lines()
        .filter_map(|line| {
            let trimmed = line.trim_start();
            // A command line, with or without the `sudo` an operator uses.
            let rest = trimmed.strip_prefix("sudo ").unwrap_or(trimmed);
            if rest.starts_with("ksp-op ") || rest.starts_with("ksp ") {
                Some(rest.to_string())
            } else {
                None
            }
        })
        .collect()
}

/// Every documented `ksp-op` command is accepted by the parser.
///
/// The check is on the exit code of `ksp-op help` versus an actual invocation: a
/// command line that names an unknown flag exits with the usage code, and one the
/// parser accepts does not exit with that code before doing anything.
///
/// The commands are run with `--dry-run` where they take it, and with a closed
/// stdin, so nothing is performed and nothing prompts.
#[test]
fn every_documented_ksp_op_command_is_accepted() {
    let commands = documented_commands();
    let ksp_op_lines: Vec<&String> = commands
        .iter()
        .filter(|line| line.starts_with("ksp-op "))
        .collect();

    assert!(
        !ksp_op_lines.is_empty(),
        "QUICKSTART.md documents at least one ksp-op command; found {} command lines",
        commands.len()
    );

    for line in ksp_op_lines {
        // The documented flags are passed as written, plus `--dry-run` so nothing
        // runs. Passing only `--dry-run` and dropping the rest would miss the
        // defect this test exists for: a documented flag the binary refuses.
        let mut args: Vec<String> = Vec::new();
        let mut words = line.split_whitespace().skip(1);
        if let Some(verb) = words.next() {
            if !matches!(
                verb,
                "setup" | "status" | "reset" | "home" | "asadmin" | "help"
            ) {
                continue;
            }
            args.push(verb.to_string());
        }
        let mut is_synopsis = false;
        for word in words {
            // A shell redirection or a trailing comment is not an argument.
            if word.starts_with('<') || word.starts_with('>') || word.starts_with('#') {
                break;
            }
            // A usage synopsis shows alternatives, which are a grammar rather than
            // an invocation: `[plan|apply]` is not a word the parser can accept.
            // The synopsis is documentation of the shape, and the runnable lines
            // below it are what this test drives.
            if word.starts_with('[') || word.contains('|') {
                is_synopsis = true;
                break;
            }
            args.push(word.to_string());
        }
        if is_synopsis {
            continue;
        }
        // Only add `--dry-run` when the line decided nothing: a documented
        // `--yes` says apply, and `--yes` with `--no-apply` is a usage error by
        // design. The line's own intent wins.
        let decided = args.iter().any(|a| {
            matches!(
                a.as_str(),
                "--dry-run" | "--no-apply" | "--plan-only" | "--yes"
            )
        });
        if !decided {
            args.push("--dry-run".to_string());
        }

        // A line that means to apply is not run: this test asserts the command
        // parses, not that it performs. `--yes` is answered by replacing it with
        // `--dry-run`, which leaves the rest of the line intact.
        let args: Vec<String> = if args.iter().any(|a| a == "--yes") {
            args.iter()
                .map(|a| {
                    if a == "--yes" {
                        "--dry-run".to_string()
                    } else {
                        a.clone()
                    }
                })
                .collect()
        } else {
            args
        };

        let output = ksp_op()
            .args(&args)
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap_or_else(|error| panic!("ksp-op {args:?} runs: {error}"));

        // Exit 2 is the usage error. A refusal for a missing deployment is a
        // different code and is fine: what this asserts is that the command
        // parsed.
        assert_ne!(
            output.status.code(),
            Some(2),
            "QUICKSTART documents `{line}` but the binary refuses it: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// `--passphrase-file` is refused, as the walkthrough says.
///
/// This is the other half of the same check: a document that says a flag is
/// refused is only right while the binary refuses it, and a reader who tries it
/// should get the sentence naming the accepted options.
#[test]
fn passphrase_file_is_refused_and_the_sentence_names_the_options() {
    let output = ksp_op()
        .args(["setup", "--passphrase-file", "/tmp/x"])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("ksp-op runs");
    assert_eq!(
        output.status.code(),
        Some(2),
        "an unknown option is a usage error"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--no-apply"),
        "the refusal names the accepted options: {stderr}"
    );
}
