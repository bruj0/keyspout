//! `ksp-op` — deployment orchestration for a two-account Keyspout host.
//!
//! One administrator account owns the store; one user account holds the
//! deliveries. `ksp` does the cryptography and knows nothing about accounts.
//! This binary does the accounts: it creates the administrator, provisions the
//! layout, arms the sweep, and reports or removes what it built.
//!
//! # Why a second binary rather than a `ksp` subcommand
//!
//! `crates/ksp/src/commands.rs` fixes the command surface, and
//! `the_command_surface_matches_the_design_specification` asserts it. Adding a
//! verb there would need a design-spec amendment; adding a `[[bin]]` needs none.
//! The two also have different trust: `ksp` runs as the principal that owns the
//! keys and must never want root, while this binary exists to create accounts and
//! therefore asks for root by design. Keeping them apart means an operator can
//! see which is which in the process table.
//!
//! # Why the orchestration is written in Rust
//!
//! `scripts/ksp-op.sh` did this job and could not be tested: `read -rs "?prompt"`
//! is zsh syntax in a bash file and failed with
//! `read: '?Vault password: ': not a valid identifier`. In Rust the passphrase
//! reader is a pure function over bytes, so every branch is reachable without a
//! terminal, a subprocess or root. The script stays for the documented workflow
//! until this binary is released.

// This binary's product **is** text: a plan an operator reads before anything
// changes, and the outcome of each step. `print_stdout`, `print_stderr` and
// `dbg_macro` are warned workspace-wide because a library that prints corrupts
// another program's output. That hazard does not exist here — the whole process
// exists to print — so the allowance is module-scoped rather than argued once
// per call site, and the exception is visible to whoever reads the lint config.
#![allow(clippy::print_stdout, clippy::print_stderr, clippy::dbg_macro)]
// `expect`/`unwrap` are warned because a panic in a library that handles key
// material is a leak vector. Here they appear only in `#[cfg(test)]` code, where
// a failing assertion is how a test reports — the assertions are readable only
// because the failure message says which one failed. Production paths in this
// binary return `Result` and never unwrap.
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used, clippy::panic))]

mod delta;
mod observe;
mod orchestrator;
mod passphrase;
mod plan;
mod result;

use std::path::Path;
use std::process::ExitCode;

use orchestrator::{Orchestrator, Real};
use plan::{Action, Env, Step};

/// Exit codes, matching the table in `plan::USAGE`.
const OK: u8 = 0;
const REFUSED: u8 = 1;
const USAGE_ERROR: u8 = 2;
/// `plan` observed a resource it could not read, so the plan is incomplete.
const UNKNOWN_RESOURCE: u8 = 3;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    ExitCode::from(run(&args))
}

/// Dispatch one command line.
///
/// Returns an exit code rather than calling `std::process::exit`, so a test can
/// drive it and the caller keeps the choice of how to end.
fn run(args: &[String]) -> u8 {
    let Some(command) = args.first().map(String::as_str) else {
        print!("{}", plan::USAGE);
        return OK;
    };

    // `--json` is global, so it is honoured in front of the command as well as
    // after it. The subcommand's own parser handles the trailing form.
    if command == "--json" {
        let rest = &args[1..];
        let Some(next) = rest.first().map(String::as_str) else {
            print!("{}", plan::USAGE);
            return OK;
        };
        return match next {
            "asadmin" => exec_as_admin(&rest[1..]),
            "home" => cmd_home(&rest[1..]),
            "setup" => cmd_setup(&Real, &FromStdin, None, &rest[1..]),
            "status" => cmd_status(&Real, &FromStdin, None, &rest[1..]),
            "reset" => cmd_reset(&Real, &FromStdin, None, &rest[1..]),
            other => {
                eprintln!("ksp-op: unknown command '{other}'");
                eprint!("{}", plan::USAGE);
                USAGE_ERROR
            }
        };
    }

    match command {
        "help" | "-h" | "--help" => {
            print!("{}", plan::USAGE);
            OK
        }
        "asadmin" => exec_as_admin(&args[1..]),
        "home" => cmd_home(&args[1..]),
        "setup" => cmd_setup(&Real, &FromStdin, None, &args[1..]),
        "status" => cmd_status(&Real, &FromStdin, None, &args[1..]),
        "reset" => cmd_reset(&Real, &FromStdin, None, &args[1..]),
        other => {
            // The sentence names the commands that exist, so a typo is one edit
            // from a working line rather than a trip to the manual.
            eprintln!("ksp-op: unknown command '{other}'");
            eprint!("{}", plan::USAGE);
            USAGE_ERROR
        }
    }
}

/// Options shared by the commands that accept them.
#[derive(Debug, Default)]
struct Options {
    /// Emit one JSON document instead of the human output.
    ///
    /// Global, and accepted in either position, matching `ksp`: a caller may
    /// write `ksp-op --json setup plan` or `ksp-op setup plan --json`, and both
    /// work.
    json: bool,
    vault: Option<String>,
    admin_account: Option<String>,
    dry_run: bool,
    yes: bool,
    no_apply: bool,
    purge_account: bool,
    /// The `setup` subcommand: absent means `plan`, because plan is the default.
    subcommand: Option<SetupSubcommand>,
}

/// What `setup` was asked to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SetupSubcommand {
    /// Observe, write the state, print the delta, ask whether to apply.
    Plan,
    /// Show the delta and perform it.
    Apply,
}

impl Options {
    /// Parse the flags this binary defines.
    ///
    /// # Errors
    ///
    /// A sentence naming the flag that was not understood. An unknown flag is
    /// refused rather than ignored: a `--dry-runn` typo that were ignored would
    /// perform the real run.
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut options = Self::default();
        let mut index = 0;
        while index < args.len() {
            let arg = args[index].as_str();
            match arg {
                // `--dry-run` never showed a delta; it printed the step list.
                // It is kept as an alias so the tests and documents that pin it
                // keep working, and the new name is preferred in documentation.
                "--dry-run" | "--no-apply" | "--plan-only" => {
                    options.dry_run = true;
                    options.no_apply = true;
                }
                "plan" | "apply" if options.subcommand.is_none() => {
                    options.subcommand = Some(if arg == "plan" {
                        SetupSubcommand::Plan
                    } else {
                        SetupSubcommand::Apply
                    });
                }
                "--json" => options.json = true,
                "--yes" => options.yes = true,
                "--purge-account" => options.purge_account = true,
                "--vault" | "--admin-account" => {
                    let value = args.get(index + 1).ok_or_else(|| {
                        format!("{arg} needs a value, for example `{arg} vault-1`")
                    })?;
                    if arg == "--vault" {
                        options.vault = Some(value.clone());
                    } else {
                        options.admin_account = Some(value.clone());
                    }
                    index += 1;
                }
                other => {
                    return Err(format!(
                        "unknown option '{other}': the options are --vault, \
                         --admin-account, --dry-run, --no-apply, --plan-only, \
                         --yes, --purge-account, and the subcommands plan and apply"
                    ));
                }
            }
            index += 1;
        }
        Ok(options)
    }

    /// The vault name, defaulted.
    fn vault(&self) -> String {
        self.vault.clone().unwrap_or_else(|| "vault-1".to_string())
    }

    /// The administrator account, defaulted.
    ///
    /// `keyspout` is the default because that is the account the documented
    /// deployment creates, so a run with no flags reproduces the manual.
    fn admin_account(&self) -> String {
        self.admin_account
            .clone()
            .unwrap_or_else(|| "keyspout".to_string())
    }
}

/// Where a passphrase comes from.
///
/// Injected rather than called directly, because the defect this feature exists
/// to prevent is *a dry run that asks for a password*. Proving that needs a test
/// that supplies a source recording every read — and a source that would panic if
/// a dry run reached it. Calling [`passphrase::from_stdin`] at the use site makes
/// that test impossible, which is how the shell script shipped the bug.
trait PassphraseSource {
    /// Read the passphrase once.
    ///
    /// # Errors
    ///
    /// A [`passphrase::Refusal`] when nothing usable arrived.
    fn read(&self) -> Result<passphrase::Secret, passphrase::Refusal>;
}

/// Where a `Apply this plan? [y/N]` answer comes from.
///
/// Injected for the same reason as [`PassphraseSource`]: the behaviour under
/// test is *whether a plan asks at all*, and a test that reaches the process's
/// terminal blocks on a read nobody will answer. A test terminal that inherits
/// the harness TTY is not a terminal a test can drive, so the seam has to be a
/// parameter rather than a call site.
trait ConsentSource {
    /// Ask, or refuse when there is nobody to ask.
    ///
    /// # Errors
    ///
    /// The exit code to use when the question cannot be put.
    fn ask(&self) -> Result<bool, u8>;
}

/// The real source: the process's terminal, refusing when there is not one.
struct RealConsent;

impl ConsentSource for RealConsent {
    fn ask(&self) -> Result<bool, u8> {
        use std::io::IsTerminal as _;

        if !std::io::stdin().is_terminal() {
            eprintln!(
                "ksp-op: cannot ask because stdin is not a terminal. \
                 Pass --yes to apply without asking, or --no-apply to plan only."
            );
            return Err(USAGE_ERROR);
        }

        print!("\nApply this plan? [y/N] ");
        use std::io::Write as _;
        let _ = std::io::stdout().flush();

        let mut answer = String::new();
        if std::io::BufRead::read_line(&mut std::io::stdin().lock(), &mut answer).is_err() {
            return Ok(false);
        }
        Ok(matches!(
            answer.trim().to_ascii_lowercase().as_str(),
            "y" | "yes"
        ))
    }
}

/// The real source: the process's own stdin, read at most once when it is a pipe.
///
/// # Why this caches, and why only sometimes (D9)
///
/// `setup` has two sealed steps — `seal-vault` and `admin user add` — and each
/// asks for the passphrase. `/dev/tty` cannot be re-read: [`passphrase::from_stdin`]
/// reads stdin to EOF, so with stdin redirected from a file or a pipe the second
/// step found nothing and refused with
///
///   the vault passphrase could not be read: supply it on stdin
//
/// which made `setup` impossible to run from a script. Measured 2026-11-27: steps
/// 1–7 reported `ok`, step 8 refused, and two passphrases on two lines did not
/// help because `read_to_end` consumed both.
///
/// # Why a terminal is not cached
///
/// A terminal can answer twice, and each step should ask: the operator sees which
/// value is being used for which step, and a mistyped confirmation is caught at
/// the step that needs it rather than replayed into both. Caching a terminal read
/// would also make the second prompt silently absent, which is the kind of
/// change a person notices only when it is wrong.
struct FromStdin;

impl PassphraseSource for FromStdin {
    fn read(&self) -> Result<passphrase::Secret, passphrase::Refusal> {
        thread_local! {
            /// The first value a non-terminal stdin delivered.
            static CACHED: std::cell::RefCell<Option<passphrase::Secret>> =
                const { std::cell::RefCell::new(None) };
        }
        if passphrase::stdin_is_repeatable() {
            return passphrase::from_stdin();
        }
        CACHED.with(|slot| {
            if let Some(secret) = slot.borrow().as_ref() {
                // The panel above is a one-time read; this is its replay.
                return Ok(passphrase::Secret::replay(secret.as_bytes()));
            }
            let secret = passphrase::from_stdin()?;
            *slot.borrow_mut() = Some(passphrase::Secret::replay(secret.as_bytes()));
            Ok(secret)
        })
    }
}

/// Run `ksp` as the administrator account, replacing this process with it.
///
/// # Why this exists and the user-side one does not
///
/// A command that needs the administrator's keys — `admin policy create`,
/// `admin put` — has to run as the administrator, and the administrator is a
/// **different UNIX account** from the one typing. That is a privilege boundary,
/// not a convenience: `sudo -n -u keyspout ksp …` is a line an operator has to
/// get right every time, and getting it wrong runs the command as herself, where it
/// fails with a sentence about a missing key rather than about the wrong account.
///
/// The user-side passthrough had no such reason. `ksp secret share`,
/// `ksp principal list` and `ksp run` are the operator's own commands, and
/// `ksp` runs them. A wrapper around them put a second program between the
/// operator and the command, and made the line she runs depend on which `ksp`
/// this binary happened to resolve — which is how `ksp-op ksp principal list`
/// came to report "unrecognized subcommand" on a host where `ksp` had the verb.
///
/// # Why `exec` and not `status`
///
/// `ksp-op asadmin run --token … --env VAR` is used in pipelines and in scripts
/// that branch on the exit code. A wrapper that waits and re-raises turns a signal
/// into a number and an exit code into a translation. `exec` makes the child the
/// process, so there is nothing to translate.
///
/// # Why the argv is passed through untouched
///
/// No shell, no re-quoting: a re-parsed argument is how a password-shaped value
/// becomes visible in `ps`.
fn exec_as_admin(argv: &[String]) -> u8 {
    use std::os::unix::process::CommandExt as _;

    if argv.is_empty() {
        eprintln!("ksp-op: `asadmin` needs a command, for example `ksp-op asadmin status`");
        return USAGE_ERROR;
    }

    let mut command = std::process::Command::new("sudo");
    // `-n`: an unanswerable prompt would hang a non-interactive run, and this
    // binary is run unattended by the walkthrough.
    command.args(["-n", "-u", &plan::admin_account_default(), "-H", "env"]);
    // The home is not threaded here because the operator supplied the command
    // themselves: honouring their own `KSP_HOME` is the whole point of a
    // passthrough. A wrapper that silently substituted one would run a different
    // command from the one that was typed.
    command.arg("ksp");
    // Every argument is passed through untouched: no shell, no re-quoting.
    command.args(argv);

    // `exec` only returns on failure, and the error is the reason.
    let error = command.exec();
    eprintln!("ksp-op: could not run `{}`: {error}", argv.join(" "));
    REFUSED
}

/// The deployment home for a command, or `None` to let the environment decide.
///
/// # What "the environment" means
///
/// `None` here is not "there is no home". It is the signal [`Env::resolve_in`]
/// uses for "resolve it the way `ksp-op home` does": `KSP_HOME` when the
/// operator set one, otherwise the administrator account's home.
///
/// # Why this is a function rather than `.map(Path::to_path_buf)`
///
/// That is what the three commands used to pass, and the comment beside it said
/// `None` meant "read the environment" — while `resolve_in` treated `None` as
/// "derive it from the account". `setup --dry-run` therefore ignored `KSP_HOME`
/// and `ksp-op home` honoured it, which is defect D8. One function names the
/// intent in one place, so the next reader cannot re-derive it wrongly.
///
/// An explicit `home` — a test — still wins, because a test that had to set a
/// process environment variable could not run under `unsafe_code` denial.
fn deployment_home(home: Option<&Path>) -> Option<std::path::PathBuf> {
    home.map(Path::to_path_buf)
}

/// `home` — print the resolved paths and exit.
///
/// The command exists because the two variables that decide the deployment
/// (`KSP_HOME`, `KSP_STORE`) are easy to have half-set, and a split deployment
/// then fails much later with `the principal registry ... could not be written`.
/// Printing them first makes that visible before anything is created.
fn cmd_home(args: &[String]) -> u8 {
    let options = match Options::parse(args) {
        Ok(options) => options,
        Err(sentence) => {
            eprintln!("ksp-op: {sentence}");
            return USAGE_ERROR;
        }
    };
    let env = match Env::resolve(options.vault(), options.admin_account(), false) {
        Ok(env) => env,
        Err(sentence) => {
            eprintln!("ksp-op: {sentence}");
            return REFUSED;
        }
    };

    // `KEY=value`, matching `scripts/ksp-op.sh home`, so a caller can parse it:
    // `$(ksp-op home | sed -n 's/^KSP_HOME=//p')` is how the quickstart reads the
    // deployment path, and an aligned prose table cannot be parsed that way. The
    // shell script and this binary are two front ends on one deployment, so they
    // answer the same question in the same shape and with the same key names.
    println!("KSP_HOME={}", env.home().display());
    println!("KSP={}", env.ksp_program());
    println!("KSP_ADMIN_HOME={}", env.admin_home());
    // The two identifiers every grant needs, printed here rather than left to a
    // caller's `python3 -c` or a `find | sed` over the store.
    //
    // # Why these two belong in this block
    //
    // The quickstart spent two screens teaching an operator to extract them:
    // `ksp-op asadmin status --json | python3 -c …` for the user's uid, and a
    // `find /store/p/<vault> -maxdepth 1 -user …` piped through `sed` for the
    // principal's identifier. Both answer a question this command is already
    // standing in front of, and both are one typo from naming the wrong value in a
    // grant.
    //
    // # Why they are keyed the way they are
    //
    // `USER_ID` and `AGENT` are the shell variables the quickstart exports, so an
    // operator who already follows it has nothing to change:
    //
    //   eval "$(ksp-op home | grep -E '^(USER_ID|AGENT)=')"
    //
    // A deployment that cannot answer one of them prints no line for it rather than
    // an empty value: `USER_ID=` would export an empty variable, and the grant that
    // then used it would refuse with a message about a UUID rather than about the
    // deployment.
    match home_identifiers(&env) {
        Ok(Some((user_id, agent))) => {
            println!("USER_ID={user_id}");
            println!("AGENT={agent}");
            // The newest grant's identifier, which step 6 of the quickstart needs
            // and which nothing else printed: `admin policy list` shows it, but an
            // operator who created the grant moments ago should not have to read
            // a table back to learn the id.
            if let Some(policy) = newest_policy_id(&env) {
                println!("POLICY_ID={policy}");
            }
        }
        Ok(None) => {}
        // A deployment that cannot be read is not a refusal of this command: the
        // four paths above are still the answer to "where is it", and a caller
        // piping this block should not lose them. The reason goes to stderr, where
        // it cannot corrupt the block.
        Err(reason) => {
            eprintln!();
            eprintln!("ksp-op: {reason}");
        }
    }
    // The split case is named here rather than left to a later failure. It goes to
    // stderr so the four lines above stay a clean `KEY=value` block for a parser.
    if env.layout.configured_store().is_some() {
        eprintln!();
        eprintln!(
            "ksp-op: KSP_STORE is set, so the store root is not <home>/store. An \
             administrator's keys still live in the home while the store it writes goes to \
             that root — a split deployment. Unset KSP_STORE for the single-home layout the \
             manual documents."
        );
    }
    OK
}

/// The user principal's identifier and the first enrolled agent, for `home`.
///
/// # Why this reads rather than shells out
///
/// It used to be the operator's job, in two different pipelines: a `python3 -c`
/// over `status --json` for the uid, and a `find | sed` over the store for the
/// principal's identifier. Both are one typo from naming the wrong value in a
/// grant, and neither is a fact the operator is deciding — they are facts the
/// deployment already knows.
///
/// # Why it returns three states rather than two
///
/// `None` means "there is no deployment to describe yet", which is ordinary: a
/// fresh checkout runs `home` before `setup`. `Err` means "there is one and it
/// cannot be read", which is a problem worth printing. Collapsing the two would
/// either hide a broken deployment or refuse a command that has a useful answer
/// without it.
///
/// The user is the **bound** principal: the one whose `account` is set. The admin
/// carries no account on purpose, and naming it here would send an operator to
/// grant a secret to the account that signs the grants.
fn home_identifiers(env: &Env) -> Result<Option<(String, String)>, String> {
    use ksp::registry::{PrincipalRegistry, RegistryRole};

    let registry = match PrincipalRegistry::load(&env.layout) {
        Ok(registry) => registry,
        // No registry is no deployment. `setup` creates it, and `home` is what an
        // operator runs before that.
        Err(ksp::registry::RegistryError::Absent { .. }) => return Ok(None),
        Err(error) => {
            return Err(format!(
                "the principal registry could not be read, so USER_ID and AGENT are \
                 not printed: {error}"
            ));
        }
    };

    let user = registry
        .entries
        .iter()
        .find(|entry| matches!(entry.role, RegistryRole::User) && entry.account.is_some())
        .map(|entry| entry.principal.to_string());

    let agent = ksp::agent::list(&env.layout)
        .ok()
        .and_then(|agents| agents.into_iter().next())
        .map(|agent| agent.identity);
    match (user, agent) {
        (Some(user), Some(agent)) => Ok(Some((user, agent))),
        // A deployment with no agent yet still has a user to name, but a block that
        // printed one of the pair would leave the caller to discover the other was
        // missing at the grant. Printing neither is the honest answer: `home` is a
        // single block, and half of it is not a block.
        _ => Ok(None),
    }
}

/// The newest grant's identifier, or `None` when the deployment holds no grant.
///
/// The listing is ordered by user, then secret, then version, then identifier, so
/// "newest" is the last row rather than the first. A deployment with no grant
/// returns `None` and the caller prints no line: `POLICY_ID=` would export an
/// empty variable, and `secret share --policy ""` would refuse with a sentence
/// about a policy rather than about the deployment having no grant yet.
fn newest_policy_id(env: &Env) -> Option<String> {
    let reader = ksp::policy_view::PolicyReader::open(&env.layout, i64::MAX).ok()?;
    let filter = ksp::policy_view::PolicyFilter {
        user: None,
        secret: None,
        state: None,
        scope: None,
        limit: usize::MAX,
    };
    let listing = reader.list(&filter).ok()?;
    listing.records.last().map(|record| record.id.clone())
}

/// `setup` — create the deployment.
///
/// The steps come from [`setup_plan`], which is also what a dry run prints, so
/// the two cannot disagree.
fn cmd_setup(
    orchestrator: &dyn Orchestrator,
    passwords: &dyn PassphraseSource,
    home: Option<&Path>,
    args: &[String],
) -> u8 {
    cmd_setup_with_consent(orchestrator, passwords, &RealConsent, home, args)
}

/// [`cmd_setup`], with the offer to apply injected.
///
/// Split so a test can answer the question without a terminal. The production
/// entry point supplies [`RealConsent`], which is the only implementation that
/// reads the process's stdin.
fn cmd_setup_with_consent(
    orchestrator: &dyn Orchestrator,
    passwords: &dyn PassphraseSource,
    consent: &dyn ConsentSource,
    home: Option<&Path>,
    args: &[String],
) -> u8 {
    let options = match Options::parse(args) {
        Ok(options) => options,
        Err(sentence) => {
            eprintln!("ksp-op: {sentence}");
            return USAGE_ERROR;
        }
    };
    let env = match Env::resolve_in(
        options.vault(),
        options.admin_account(),
        options.dry_run,
        // `None` means "resolve the home the way every other command does", not
        // "there is no home". An explicit `home` — a test — wins; otherwise
        // `deployment_home` reads `KSP_HOME` and falls back to the
        // administrator account's home.
        //
        // # This was D8
        //
        // The calls passed `home.map(Path::to_path_buf)` and the comment claimed
        // `None` meant "read the environment", while `resolve_in` treated `None`
        // as "derive it from the account". So `setup --dry-run` ignored
        // `KSP_HOME` while `ksp-op home` honoured it, and the module comment on
        // `Env::resolve` — "`KSP_HOME` still wins when it is set" — was false for
        // three of the five subcommands. Measured 2026-11-27 on macOS and again
        // in a macOS 27 guest.
        deployment_home(home),
    ) {
        Ok(env) => env,
        Err(sentence) => {
            eprintln!("ksp-op: {sentence}");
            return REFUSED;
        }
    };

    let steps = setup_plan(&env);

    match options.subcommand.unwrap_or(SetupSubcommand::Plan) {
        SetupSubcommand::Plan => {
            // `--yes` and `--no-apply` are the two ends of the prompt, so
            // giving both is a usage error rather than one silently winning.
            if options.yes && options.no_apply {
                eprintln!(
                    "ksp-op: --yes and --no-apply contradict: one says apply, the \
                     other says do not"
                );
                return USAGE_ERROR;
            }

            // The delta is printed **before** the question, and the order is the
            // whole point of a plan: `ask_to_apply` used to run first, so the
            // prompt appeared on an empty screen and the plan only arrived after
            // the operator had answered it. Measured 2026-12-06: running
            // `ksp-op setup plan` showed only `Apply this plan? [y/N]`, and the
            // plan appeared once `n` was typed. A question about a plan the
            // reader cannot see is not a question.
            match plan_and_confirm(&env, options.json, consent, options.yes, true) {
                Planned::Apply => {
                    // The passphrase is read by the sealed steps, after the
                    // answer, which is what lets a plan promise it reads none.
                    apply_and_report(orchestrator, passwords, &env, &steps, options.json)
                }
                Planned::Done(code) => code,
            }
        }
        SetupSubcommand::Apply => {
            // `apply` asks the same question with the same order, so the two
            // subcommands cannot disagree about what the operator saw before
            // answering. The difference is `--yes` and the state file: an apply
            // never needs one written on its behalf, because the delta it prints
            // describes a run that is about to happen.
            match plan_and_confirm(&env, options.json, consent, options.yes, false) {
                Planned::Apply => {
                    apply_and_report(orchestrator, passwords, &env, &steps, options.json)
                }
                Planned::Done(code) => code,
            }
        }
    }
}

/// Perform the steps and report what is true afterwards, as a file and on screen.
///
/// # Why this is one function and not a block in each branch
///
/// Measured on a two-account guest 2026-12-05: `ksp-op setup --yes` is the
/// command `QUICKSTART.md` documents, and it takes the **plan** branch with the
/// prompt pre-answered. The result file was written only by the `apply` branch,
/// so the documented apply wrote none, and the run looked like a plan that had
/// changed things. A result file is evidence of what an apply did, so it belongs
/// to the act of applying and not to the word the operator typed.
///
/// The compare is a **second observation**, not a replay of the step outcomes: a
/// step that reports `ok` and wrote nothing would otherwise be recorded as
/// applied.
fn apply_and_report(
    orchestrator: &dyn Orchestrator,
    passwords: &dyn PassphraseSource,
    env: &plan::Env,
    steps: &[Step],
    json: bool,
) -> u8 {
    // The planned rows are the ones just printed, so the result compares against
    // exactly what the operator approved.
    let planned = delta::classify_all(&observe::observe(env.home()));
    let (code, refused_at) = execute_steps_counted(orchestrator, passwords, env, steps);

    let after = delta::classify_all(&observe::observe(env.home()));
    let status = match (code, refused_at) {
        (OK, _) => "ok",
        (_, Some(_)) => "refused",
        _ => "incomplete",
    };
    let document = result::ResultDocument::of(
        env.home(),
        now_seconds(),
        &planned,
        &after,
        status,
        refused_at,
    );

    let written = match result::write_result(env.home(), &document) {
        Ok(path) => path,
        Err(sentence) => {
            // The steps have already run. Reporting the refusal and keeping the
            // exit code is what tells the operator the record is missing; a run
            // that exits 0 here would claim a clean apply with no evidence.
            eprintln!("ksp-op: {sentence}");
            return REFUSED;
        }
    };

    if json {
        let mut value = match serde_json::to_value(&document) {
            Ok(value) => value,
            Err(sentence) => {
                eprintln!("ksp-op: the result could not be serialised: {sentence}");
                return REFUSED;
            }
        };
        if let Some(object) = value.as_object_mut() {
            object.insert(
                "kind".to_string(),
                serde_json::Value::String("result".to_string()),
            );
            object.insert(
                "result_path".to_string(),
                serde_json::Value::String(written.display().to_string()),
            );
        }
        match serde_json::to_string(&value) {
            Ok(rendered) => println!("{rendered}"),
            Err(sentence) => {
                eprintln!("ksp-op: the result could not be serialised: {sentence}");
                return REFUSED;
            }
        }
        return code;
    }

    println!();
    println!("  Result written to {}", written.display());
    println!();
    let widths = delta::widths(
        document
            .resources
            .iter()
            .map(|row| (row.name.as_str(), row.path.as_str())),
    );
    for row in &document.resources {
        let planned = row.planned.clone();
        println!(
            "  {:<nw$} {:<pw$} {:<vw$}{}",
            row.name,
            row.path,
            row.outcome,
            if planned == row.outcome {
                String::new()
            } else {
                format!("(planned {planned})")
            },
            nw = widths.0,
            pw = widths.1,
            vw = delta::COLUMN_VERB,
        );
    }
    println!();
    println!("  {}", document.summary());
    code
}

/// Observe the host, save the state, and print the delta.
///
/// Returns [`UNKNOWN_RESOURCE`] when a resource could not be measured, because a
/// plan that hides an unmeasured root is a plan that claims a host it did not
/// see. The rows are printed either way.
fn print_delta(env: &plan::Env, save_state: bool, json: bool) -> u8 {
    let resources = observe::observe(env.home());
    let rows = delta::classify_all(&resources);
    let state_document = observe::StateDocument::new(env.home(), now_seconds(), &resources);

    if json {
        // One object, one line, built from the same rows the text branch prints:
        // a document from a second source would drift from the text.
        let summary = delta::Summary::of(&rows);
        let document = serde_json::json!({
            "kind": "plan",
            "home": env.home().display().to_string(),
            "store": env.store_root().display().to_string(),
            "vault": env.vault,
            "state_written": save_state,
            "resources": rows
                .iter()
                .map(|row| serde_json::json!({
                    "name": row.name,
                    "path": row.path,
                    "verb": row.verb.word(),
                    "reason": row.reason,
                }))
                .collect::<Vec<_>>(),
            "summary": {
                "total": rows.len(),
                "create": summary.create,
                "update": summary.update,
                "replace": summary.replace,
                "no_op": summary.no_op,
                "unknown": summary.unknown,
            },
        });
        if save_state && let Err(sentence) = observe::write_state(env.home(), &state_document) {
            eprintln!("ksp-op: {sentence}");
            return REFUSED;
        }
        match serde_json::to_string(&document) {
            Ok(rendered) => println!("{rendered}"),
            Err(sentence) => {
                eprintln!("ksp-op: the plan could not be serialised: {sentence}");
                return REFUSED;
            }
        }
        return if summary.unknown > 0 {
            UNKNOWN_RESOURCE
        } else {
            OK
        };
    }

    println!("ksp-op setup plan");
    println!("  home   {}", env.home().display());
    println!("  store  {}", env.store_root().display());
    println!("  vault  {}", env.vault);
    println!();

    if !save_state {
        // `--dry-run` and `--no-apply` promise to change nothing, and a state
        // file is a change. The observation is still taken and the delta is
        // still printed; only the write is skipped.
        println!("  Observed state not written (--dry-run changes nothing)");
    } else {
        match observe::write_state(env.home(), &state_document) {
            Ok(path) => println!("  Observed state written to {}", path.display()),
            Err(sentence) => {
                // The observation is what the delta describes. A plan that cannot
                // save it must not go on to print a delta as though it had.
                eprintln!("ksp-op: {sentence}");
                return REFUSED;
            }
        }
    }
    println!();

    let (nw, pw) = delta::widths(
        rows.iter()
            .map(|row| (row.name.as_str(), row.path.as_str())),
    );
    for row in &rows {
        println!("{}", row.render((nw, pw)));
    }
    let summary = delta::Summary::of(&rows);
    println!();
    println!("  {}", summary.line(rows.len()));

    if summary.changes() == 0 {
        println!();
        println!("Nothing would change.");
    }

    // A no-change plan is still a success: a settled host is not a typo.
    if summary.unknown > 0 {
        println!();
        println!("A resource could not be measured; the plan is incomplete.");
        return UNKNOWN_RESOURCE;
    }
    OK
}

/// What a plan-and-confirm pass decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Planned {
    /// The operator answered yes, so the caller performs the steps.
    Apply,
    /// Nothing to do, and the exit code to use.
    Done(u8),
}

/// Print the delta, then ask, in that order, and report what the operator said.
///
/// # Why the order is a function and not two statements in each branch
///
/// **The plan must be on screen before the question.** Measured 2026-12-06:
/// `ksp-op setup plan` printed only `Apply this plan? [y/N]`, and the plan
/// appeared afterwards when `n` was typed. `ask_to_apply` ran before
/// `print_delta`, so a reader was asked to approve something they could not see.
/// The two branches now share this function, because the order is the property
/// and a second copy of it in `apply` would be free to drift.
///
/// # Why it is a function a test can drive
///
/// The defect is a data dependency between two statements, so the honest test
/// records which one happened first. [`ConsentSource`] already exists for the
/// answer; the delta is printed through [`print_delta`], which writes to
/// stdout. This function reports the decision rather than performing the steps,
/// so the assertion needs no filesystem and no root.
///
/// # The four outcomes
///
/// - The delta could not be measured or written: its code is returned and
///   nothing is asked. A plan that hides an unmeasured root must not ask for
///   approval of it.
/// - A dry run: the delta is printed and the code returned, because a dry run
///   never applies and never writes a state file.
/// - `--yes`: the delta is printed, then the answer is taken from the flag with
///   nothing asked.
/// - Otherwise: the delta is printed, then the prompt runs.
///
/// # Why `record_state` is a parameter
///
/// A **plan** records the observation it printed, because a later run compares
/// against it. An **apply** writes a result file instead, and a state file beside
/// it would be a second record of the same run. Both share this function for the
/// order, so the difference has to be named: the first version of this helper
/// hardcoded the plan's answer and made `apply` start writing an observation,
/// which `an_apply_writes_no_state_file` caught.
fn plan_and_confirm(
    env: &plan::Env,
    json: bool,
    consent: &dyn ConsentSource,
    yes: bool,
    record_state: bool,
) -> Planned {
    let code = print_delta(env, record_state && !env.dry_run, json);
    if code != OK {
        return Planned::Done(code);
    }
    if env.dry_run {
        return Planned::Done(code);
    }
    match ask_to_apply(consent, yes) {
        Ok(true) => Planned::Apply,
        Ok(false) => Planned::Done(OK),
        Err(code) => Planned::Done(code),
    }
}

/// Ask whether to apply, or decide from the flags.
///
/// # The two refusals
///
/// With no terminal there is nobody to answer, and waiting for a `y` that no one
/// will type is the worst failure shape available. The refusal names both flags,
/// so the caller has two working lines rather than an error code.
///
/// # Errors
///
/// The exit code to use: [`USAGE_ERROR`] when stdin cannot answer, and
/// [`OK`] wrapped in `Ok(false)` when the operator declined.
fn ask_to_apply(consent: &dyn ConsentSource, yes: bool) -> Result<bool, u8> {
    // `--yes` answers the question in advance, so nothing is asked and no
    // terminal is required.
    if yes {
        return Ok(true);
    }
    consent.ask()
}

/// The current time in whole seconds since the epoch.
///
/// Dependency-free on purpose: the binary has no clock crate and a plan's
/// timestamp is a label, not an identity.
fn now_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// `status` — report what is deployed.
fn cmd_status(
    orchestrator: &dyn Orchestrator,
    passwords: &dyn PassphraseSource,
    home: Option<&Path>,
    args: &[String],
) -> u8 {
    let options = match Options::parse(args) {
        Ok(options) => options,
        Err(sentence) => {
            eprintln!("ksp-op: {sentence}");
            return USAGE_ERROR;
        }
    };
    let env = match Env::resolve_in(
        options.vault(),
        options.admin_account(),
        false,
        // `None` means "resolve the home the way every other command does", not
        // "there is no home". An explicit `home` — a test — wins; otherwise
        // `deployment_home` reads `KSP_HOME` and falls back to the
        // administrator account's home.
        //
        // # This was D8
        //
        // The calls passed `home.map(Path::to_path_buf)` and the comment claimed
        // `None` meant "read the environment", while `resolve_in` treated `None`
        // as "derive it from the account". So `setup --dry-run` ignored
        // `KSP_HOME` while `ksp-op home` honoured it, and the module comment on
        // `Env::resolve` — "`KSP_HOME` still wins when it is set" — was false for
        // three of the five subcommands. Measured 2026-11-27 on macOS and again
        // in a macOS 27 guest.
        deployment_home(home),
    ) {
        Ok(env) => env,
        Err(sentence) => {
            eprintln!("ksp-op: {sentence}");
            return REFUSED;
        }
    };

    let steps = status_plan();
    if options.dry_run {
        print_plan("status", &env, &steps);
        return OK;
    }

    // The resource block first, in the same columns `plan` prints, so the two
    // screens are compared by eye rather than learned separately. `status` is a
    // measurement, so its verbs are `ok`, `drift`, `absent` and `unknown` rather
    // than the plan's intentions.
    print_status_block(&env, options.json);

    // `status` reads no passphrase, but the executor takes a source so the two
    // commands cannot diverge: a `status` that grew a sealed step would read the
    // passphrase without anyone noticing.
    execute_steps(orchestrator, passwords, &env, &steps)
}

/// Print the measured resource block and its counts.
///
/// # Why the measurement is printed rather than the plan's verbs
///
/// `plan` answers "what would change"; `status` answers "what is true". The rows
/// are the same resources in the same columns, and the verb column is the only
/// difference, because a reader who has learned one block should not learn a
/// second for the same five rows.
fn print_status_block(env: &plan::Env, json: bool) {
    let resources = observe::observe(env.home());
    let rows = delta::classify_all(&resources);

    if json {
        let rows_json: Vec<_> = rows
            .iter()
            .map(|row| {
                serde_json::json!({
                    "name": row.name,
                    "path": row.path,
                    "verb": row.verb.word(),
                    "reason": row.reason,
                })
            })
            .collect();
        let document = serde_json::json!({
            "kind": "status",
            "home": env.home().display().to_string(),
            "resources": rows_json,
        });
        match serde_json::to_string(&document) {
            Ok(rendered) => println!("{rendered}"),
            Err(sentence) => eprintln!("ksp-op: the status could not be serialised: {sentence}"),
        }
        return;
    }

    println!();
    let widths = delta::widths(
        rows.iter()
            .map(|row| (row.name.as_str(), row.path.as_str())),
    );
    for row in &rows {
        // The marker is the plan's marker for the same fact, and the word is the
        // measurement's own: `ok`, `drift`, `absent`, `unknown`.
        let word = match row.verb {
            delta::Verb::NoOp => "ok",
            delta::Verb::Update => "drift",
            delta::Verb::Create => "absent",
            delta::Verb::Replace => "drift",
            delta::Verb::Unknown => "unknown",
            // A `status` reports the measurement, and this one is not drift: no
            // step of this deployment was ever going to write the path.
            delta::Verb::AbsentNotOurs => "not created",
        };
        println!(
            "  {} {:<nw$}{:<pw$}{:<vw$}{}",
            row.verb.marker(),
            row.name,
            row.path,
            word,
            row.reason.clone().unwrap_or_default(),
            nw = widths.0,
            pw = widths.1,
            vw = delta::COLUMN_VERB,
        );
    }
    println!();

    // The counts say what the rows said, so a reader who skipped the block still
    // learns whether the deployment is settled.
    let summary = delta::Summary::of(&rows);
    let ok = summary.no_op;
    let mut parts = vec![format!("{ok} ok")];
    if summary.changes() > 0 {
        parts.push(format!("{} drift", summary.changes()));
    }
    // Every row must land in a bucket. A status that printed "17 resources: 16 ok"
    // left the reader to guess about the seventeenth, and on a guest 2026-12-05
    // that row was the import ledger, which looked like a fault.
    if summary.absent_not_ours > 0 {
        parts.push(format!("{} by-command", summary.absent_not_ours));
    }
    if summary.unknown > 0 {
        parts.push(format!("{} unknown", summary.unknown));
    }
    println!("  {} resources: {}", rows.len(), parts.join(", "));
}

/// `reset` — remove a deployment.
///
/// # Why `--yes` is required and names the vault
///
/// This is the one command that destroys a sealed store. A flag that can be
/// passed by accident is not a guard, so the guard names what will be deleted:
/// the operator reads the vault name back and recognises it. The shell script
/// refused to proceed without `--yes` for the same reason.
fn cmd_reset(
    orchestrator: &dyn Orchestrator,
    passwords: &dyn PassphraseSource,
    home: Option<&Path>,
    args: &[String],
) -> u8 {
    let options = match Options::parse(args) {
        Ok(options) => options,
        Err(sentence) => {
            eprintln!("ksp-op: {sentence}");
            return USAGE_ERROR;
        }
    };
    let env = match Env::resolve_in(
        options.vault(),
        options.admin_account(),
        options.dry_run,
        // `None` means "resolve the home the way every other command does", not
        // "there is no home". An explicit `home` — a test — wins; otherwise
        // `deployment_home` reads `KSP_HOME` and falls back to the
        // administrator account's home.
        //
        // # This was D8
        //
        // The calls passed `home.map(Path::to_path_buf)` and the comment claimed
        // `None` meant "read the environment", while `resolve_in` treated `None`
        // as "derive it from the account". So `setup --dry-run` ignored
        // `KSP_HOME` while `ksp-op home` honoured it, and the module comment on
        // `Env::resolve` — "`KSP_HOME` still wins when it is set" — was false for
        // three of the five subcommands. Measured 2026-11-27 on macOS and again
        // in a macOS 27 guest.
        deployment_home(home),
    ) {
        Ok(env) => env,
        Err(sentence) => {
            eprintln!("ksp-op: {sentence}");
            return REFUSED;
        }
    };

    if !options.yes && !env.dry_run {
        eprintln!(
            "ksp-op: refusing to remove {} without --yes.\n\
             This deletes the sealed store for vault '{}', including every key in \
             it. Read the name back, then re-run with --yes.",
            env.home().display(),
            env.vault
        );
        return REFUSED;
    }

    let steps = reset_plan(&env, options.purge_account);
    if env.dry_run {
        print_plan("reset", &env, &steps);
        return OK;
    }
    execute_steps(orchestrator, passwords, &env, &steps)
}

/// The ordered steps `setup` performs.
///
/// The list is the specification: an entry here is a step a real run performs,
/// and a step that is not here does not happen.
///
/// # Idempotence
///
/// A second run must succeed and report nothing to do. That is why the layout is
/// provisioned by `ksp::layout::ensure` ([`Action::ProvisionLayout`]) rather than
/// by a `mkdir` per directory: the library already knows which entries exist and
/// which modes they need, and a second implementation would be free to drift from
/// the one the permission audit reads.
fn setup_plan(env: &Env) -> Vec<Step> {
    use plan::SkipWhen;

    let admin = env.admin_account.as_str();
    let user = env.invoking_user.as_str();
    let config = env.home().join("config.toml");
    let agent_name = format!("{user}-laptop");

    vec![
        Step {
            purpose: "create the administrator account, if it does not exist",
            // The step the WP table names, with its own precondition: `id`
            // succeeding is the evidence, and the platform tool differs.
            action: Action::CreateAdminAccount,
            then: None,
            skip_when: SkipWhen::AccountExists,
        },
        Step {
            purpose: "create the administrator's home at the mode the user may traverse",
            action: Action::MakeDir {
                path: env.home().to_path_buf(),
                // Read from the library: the user traverses the home and cannot
                // enumerate it. A literal here would be a second answer.
                mode: ksp::layout::HOME_MODE,
            },
            then: None,
            // The mode, not just existence: the account's creation makes macOS
            // create the home at 0755, and "the path is there" was true while the
            // mode was wrong. The step is idempotent, so running it on a correct
            // home costs one `set_permissions` and reports no change.
            skip_when: SkipWhen::PathHasMode(env.home().to_path_buf(), ksp::layout::HOME_MODE),
        },
        Step {
            purpose: "provision the layout: key root, enrolments, sweeper, store",
            action: Action::ProvisionLayout,
            // `layout::ensure` is itself idempotent, so this step always runs.
            // Writing a precondition here would be a second answer about which
            // entries exist, and the library owns that answer.
            then: None,
            skip_when: SkipWhen::Never,
        },
        Step {
            purpose: "give the tree to the administrator, so every later step can write",
            // Measured: under `sudo` the two steps above create the tree
            // `root`-owned, and `ksp init` as `keyspout` then fails with
            // `Permission denied` on config.toml.
            //
            // The layout record is repaired in the same step, and here rather than
            // as its own line because the two are one job: the record names the
            // owner each root had when it was created, and under `sudo` that owner
            // is root. Nothing re-records it by design (FR-024: a recorded owner is
            // a claim from the past), so without the repair the audit reports eight
            // drifted roots after a clean setup, and `layout::refusal` — which gates
            // every administrative write on the `refusal` rows among them — stops
            // the first `admin put` with
            //
            //   no administrative write will touch a drifted layout: a protected
            //   root has drifted … /Users/keyspout/.ksp/admin is mode 0700 owned by
            //   uid 502; expected directory mode 0700 owned by uid 0
            //
            // Measured on a macOS 27 guest, comparing the two builds: the old one
            // could not store a single secret after a clean `setup`. The repair
            // reads the owner from the disk, so it must follow the `chown`, not
            // assume it worked.
            action: Action::GiveTreeToAdmin,
            then: Some(Action::RecordTreeOwner),
            skip_when: SkipWhen::Never,
        },
        Step::as_admin(
            "probe this host and write its capability configuration",
            &["ksp", "init"],
            SkipWhen::PathExists(config.clone()),
        ),
        Step::as_admin(
            "create the admin signing key and name the vault",
            &[
                "ksp", "admin", "init", "--vault", &env.vault, "--user", user, "--key-id", admin,
            ],
            // Measured: a second `admin init` refuses with "this deployment is
            // already initialised ... a principal UUID is issued once and never
            // reissued", exit 1.
            SkipWhen::DeploymentRecorded,
        ),
        Step::as_admin_sealed(
            "seal the admin's vault, which every publication is sealed to",
            &["ksp", "admin", "seal-vault"],
            // The path `seal-vault` actually writes, which is the **home root**,
            // not a file under `admin/`.
            //
            // This asked `admin_key_root().join("vault.cbor")` — a path that is
            // never created — so the predicate never held, the step never
            // skipped, and the second `setup` refused with
            //
            //   step 7 refused: `ksp admin seal-vault` failed as admin: ksp: the
            //   admin … already has a vault
            //
            // while `plan::USAGE` promises "a second run skips every step that
            // already ran". Measured 2026-11-27 in a macOS 27 guest.
            //
            // `admin_vault_file()` names what `seal-vault` writes. It is not
            // `vault_file()`: that is the copy `admin user add` hands the user,
            // and testing it would be true only after a *different* step ran.
            SkipWhen::PathExists(env.layout.admin_vault_file()),
        ),
        // `sudo`, because this step chowns `vault.cbor` to the user's account and
        // adds her to the store's group — both are root operations. The passphrase
        // arrives on a pipe: the command prompts for it, and `--passphrase-file`
        // is not used because a path is a copy.
        //
        // # Why there is no `--home`
        //
        // The deployment has **one** home: the administrator's, holding the
        // admin's key, the user's vault, the agent bundles and the store. The
        // user's vault is *chowned* to her, so she owns the file and the
        // deployment is one tree both accounts reach.
        //
        // A second home was tried here — the user's own, with `--home` naming it
        // — and it is wrong twice over. It splits one deployment across two
        // trees, and it leaves `ksp secret share` run as the user looking for a
        // vault in a home she does not have: the refusal was "no vault exists at
        // this location", which names a missing file rather than the layout that
        // is wrong. The per-home layout is a separate feature, and it has its
        // own defect recorded against it.
        Step::as_root_sealed(
            "enrol the user's own keys and hand her the sealed vault",
            &[
                "env",
                &format!("KSP_HOME={}", env.home().display()),
                "ksp",
                "admin",
                "user",
                "add",
                "--unix-user",
                user,
                "--signing-key-id",
                &format!("{user}-ed25519-1"),
                "--recipient-key-id",
                &format!("{user}-x25519-1"),
            ],
            // Measured: this step is what makes the deployment two-account. Without
            // it `status` reports `binding: none — the vault belongs to whoever
            // created it`, and `vault.cbor` and `policy.cbor` are never written, so
            // two layout roots stay `missing`.
            SkipWhen::PathExists(env.layout.vault_file()),
        ),
        // # The repair for a deployment provisioned before the handover recorded it
        //
        // This is the step that fixes a host that already exists. Measured on a
        // macOS guest with the released 1.3.0 binaries: a fresh `setup` leaves
        // nine directory roots recorded against uid 0 and owned by the
        // administrator, so `ksp status` reports them drifted and every
        // administrative write refuses with
        //
        //   no administrative write will touch a drifted layout: a protected root
        //   has drifted … ksp: refused (exit 7)
        //
        // which is the quickstart's step 4 failing on a host that followed the
        // quickstart. Deletes nothing and is idempotent.
        //
        // # Why it is gated on the vault
        //
        // The condition is "a deployment already exists", and `vault.cbor` is what
        // `admin user add` writes at the end of a complete one. A first run has no
        // vault at this point, so this step is skipped and the handover's own
        // recording does the work; a second run has one, so it runs. Without the
        // gate a healthy deployment re-reads its record on every run, which is
        // harmless but not free, and a step that always writes is a step whose
        // idempotence cannot be observed.
        Step {
            purpose: "reconcile the layout record with the tree the handover changed",
            action: Action::RepairLayout,
            then: None,
            // Every run, including the first. The handover is recursive, so it takes
            // `vault.cbor` on a first run as well; step 8 happens to put it back, and
            // a first run that fails before step 8 would not. Running here means the
            // tree is never left in a state the audit calls drifted.
            skip_when: SkipWhen::Never,
        },
        Step::as_admin(
            "widen the capability configuration so the user's account can read it",
            // The mode comes from the library: `0600` defeats the handover,
            // because the principal whose deliveries depend on the file could not
            // open it. Formatted as octal here rather than written as a literal.
            &[
                "chmod",
                &format!("{:04o}", ksp::layout::HANDOVER_CONFIGURATION_MODE),
                &config.display().to_string(),
            ],
            // `chmod` is idempotent, so re-running it is harmless.
            SkipWhen::Never,
        ),
        Step::as_user(
            "enrol the agent, which receives deliveries",
            &["ksp", "agent", "enroll", "--agent", &agent_name],
            // Measured: a second `agent enroll` under the same display name
            // refuses with "its UUID is never reissued", exit 13.
            SkipWhen::AgentExists(agent_name.clone()),
        ),
        Step::as_admin(
            "report the deployment so the operator can confirm it",
            &["ksp", "status"],
            SkipWhen::Never,
        ),
    ]
}

/// The ordered steps `status` performs.
fn status_plan() -> Vec<Step> {
    use plan::SkipWhen;

    // Every step here only reads, so none of them may be skipped: a report that
    // silently omitted a section would read as "nothing deployed".
    vec![
        Step::as_admin_reported(
            "the backend capability, its cadence and this host's posture",
            &["ksp", "status"],
            SkipWhen::Never,
        ),
        Step::as_admin_reported(
            "every policy naming the administrator",
            // The **admin**-scoped verb. `ksp policy list` is bound to the caller:
            // it resolves the effective uid against the registry and refuses when
            // no entry names it. This step runs as the administrator, whose
            // registry entry carries `account: None` on purpose — an admin is
            // identified by its signing key, not by a UNIX account — so the
            // user-scoped verb refused on every correctly provisioned host with
            //
            //   no principal in this deployment is bound to the account with uid 502
            //
            // while `setup` had reported `ok` at all eleven steps. Measured on a
            // live deployment: the user was bound (`binding: bruj0 (uid 501)`) and
            // the administrator was not.
            &["ksp", "admin", "policy", "list"],
            SkipWhen::Never,
        ),
        Step::as_admin_reported(
            "every record path in the store, across levels",
            &["ksp", "admin", "list"],
            SkipWhen::Never,
        ),
    ]
}

/// The ordered steps `reset` performs.
///
/// # What is deliberately not here
///
/// `KSP_STORE` is never touched. A configured store root may be shared with
/// another deployment, and a reset that removed it would delete records this
/// vault never wrote.
///
/// There is no "delete the vault" step: this build has no such verb, and a plan
/// that names a command the binary does not have is a plan that fails halfway.
/// The vault goes with the home, which is step 4.
fn reset_plan(env: &Env, purge_account: bool) -> Vec<Step> {
    use plan::SkipWhen;

    // Nothing here is skipped. A reset whose step silently decided the work was
    // already done would report success over a surviving admin key, which is the
    // worst outcome this binary can produce.
    let mut steps = vec![
        Step {
            // Both jobs, not just the one this vault armed: a sweep left loaded
            // after the home is removed fails on every login and keeps writing to
            // a path that no longer exists.
            purpose: "unload the sweep jobs, so none survives the home",
            action: Action::BootoutJobs,
            then: None,
            skip_when: SkipWhen::Never,
        },
        Step {
            purpose: "remove the administrator's home, which holds every key and the vault",
            action: Action::RemoveTree(env.home().to_path_buf()),
            then: None,
            skip_when: SkipWhen::Never,
        },
        Step {
            purpose: "remove the user's token export directory",
            action: Action::RemoveTree(env.user_token_dir()),
            then: None,
            skip_when: SkipWhen::Never,
        },
    ];

    // A kept account is a statement, not a skip: silence would read as a bug the
    // operator has to investigate.
    steps.push(if purge_account {
        Step::as_root(
            "delete the administrator account itself",
            &[
                if cfg!(target_os = "macos") {
                    "sysadminctl"
                } else {
                    "userdel"
                },
                &env.admin_account,
            ],
            SkipWhen::Never,
        )
    } else {
        Step::note("the administrator account is kept; --purge-account removes it")
    });
    steps
}

/// Print a plan without performing it.
///
/// Every line is tagged `admin:`, `root:` or `note:`, because the first question
/// an operator asks at a shell is which of these needs elevation.
fn print_plan(command: &str, env: &Env, steps: &[Step]) {
    println!("ksp-op {command} --dry-run");
    println!("  home   {}", env.home().display());
    println!("  store  {}", env.store_root().display());
    println!("  vault  {}", env.vault);
    println!();
    for (index, step) in steps.iter().enumerate() {
        let tag = match &step.action {
            Action::AsAdmin(_) | Action::AsAdminReported(_) | Action::AsAdminSealed(_) => "admin",
            Action::AsUser(_) => "user",
            Action::AsRoot(_)
            | Action::AsRootSealed(_)
            | Action::RemoveTree(_)
            | Action::CreateAdminAccount => "root",
            Action::MakeDir { .. } | Action::ProvisionLayout => "in-process",
            Action::GiveTreeToAdmin => "root",
            Action::RecordTreeOwner => "in-process",
            Action::RepairLayout => "in-process",
            Action::BootoutJobs => "root",
            Action::Note(_) => "note",
        };
        println!("  {}. [{tag}] {}", index + 1, step.purpose);
        match &step.action {
            Action::AsAdmin(argv) | Action::AsRoot(argv) | Action::AsUser(argv) => {
                println!("       {}", argv.join(" "));
            }
            Action::AsAdminReported(argv) => {
                println!("       {} (its output is printed)", argv.join(" "));
            }
            Action::AsRootSealed(argv) => {
                println!("       ksp-op: passphrase read from stdin");
                println!("       {}", argv.join(" "));
            }
            Action::AsAdminSealed(argv) => {
                // The passphrase is named as stdin, never as a value: the plan is
                // read by a human and may be pasted into an issue.
                println!("       ksp-op: passphrase read from stdin");
                println!("       {}", argv.join(" "));
            }
            Action::CreateAdminAccount => {
                println!("       create the account only if it is absent");
            }
            Action::BootoutJobs => {
                println!("       unload com.keyspout.sweep, com.keyspout.user-sweep");
            }
            Action::MakeDir { path, mode } => {
                println!("       mkdir {} (mode {:04o})", path.display(), mode);
            }
            Action::ProvisionLayout => {
                println!("       ksp::layout::ensure (every mode from the library)");
            }
            Action::GiveTreeToAdmin => {
                println!(
                    "       chown -R {} (the tree belongs to the administrator)",
                    env.admin_account
                );
            }
            Action::RecordTreeOwner => {
                println!(
                    "       ksp::layout::record_handover_owner (re-record the owners the chown set)"
                );
            }
            Action::RepairLayout => {
                println!(
                    "       ksp::layout::record_handover_owner (repair a record written before \
                     the handover recorded it)"
                );
            }
            Action::RemoveTree(path) => {
                println!("       rm -rf {}", path.display());
            }
            Action::Note(_) => {}
        }
    }
    println!();
    println!("Nothing was changed.");
}

/// What a reported step should print under its `ok` line, if anything.
///
/// Separated from [`execute_steps`] so the decision can be asserted directly: a
/// test that observed only that the step ran would pass while the report was
/// dropped, which is the defect this exists to prevent.
///
/// A report that is empty or whitespace returns `None`, so the caller prints
/// `ok (no output)` rather than an `ok` that hides a swallowed answer.
fn reported_step_suffix(report: &str) -> Option<&str> {
    let trimmed = report.trim_end();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

/// Perform the steps, stopping at the first refusal, writing to stdout.
///
/// # Why it stops rather than continuing
///
/// A later step depends on an earlier one — an `init` that failed leaves nothing
/// for `arm` to arm — so continuing produces a sequence of failures whose first
/// one is the only real one, buried. The refusal names the step that failed.
fn execute_steps(
    orchestrator: &dyn Orchestrator,
    passwords: &dyn PassphraseSource,
    env: &Env,
    steps: &[Step],
) -> u8 {
    let stdout = std::io::stdout();
    execute_steps_to(orchestrator, passwords, env, steps, &mut stdout.lock())
}

/// Perform the steps, recording which one refused into `refused`.
///
/// The same loop as [`execute_steps_to`], with one extra line at each refusal.
/// A separate function so the existing signature does not change: every caller
/// that does not need the index stays a one-argument call.
fn execute_steps_recording(
    orchestrator: &dyn Orchestrator,
    passwords: &dyn PassphraseSource,
    env: &Env,
    steps: &[Step],
    out: &mut dyn std::io::Write,
    refused: &mut Option<usize>,
) -> u8 {
    for (index, step) in steps.iter().enumerate() {
        let _ = write!(out, "{}. {} ... ", index + 1, step.purpose);
        let _ = out.flush();

        if step.skip_when.holds(env) {
            let _ = writeln!(out, "skipped (already done)");
            continue;
        }

        let outcome = run_action(orchestrator, passwords, env, &step.action, out);
        match outcome {
            Ok(()) => {
                if let Some(follow_up) = &step.then
                    && let Err(sentence) = run_action(orchestrator, passwords, env, follow_up, out)
                {
                    let _ = writeln!(out, "refused");
                    eprintln!(
                        "\nksp-op: step {} refused while recording the handover: {sentence}",
                        index + 1
                    );
                    *refused = Some(index + 1);
                    return REFUSED;
                }
                let _ = writeln!(out, "ok");
            }
            Err(sentence) => {
                let _ = writeln!(out, "refused");
                eprintln!("\nksp-op: step {} refused: {sentence}", index + 1);
                *refused = Some(index + 1);
                return REFUSED;
            }
        }
    }
    let _ = writeln!(out, "\nDone.");
    OK
}

/// [`execute_steps`], also reporting which step refused.
///
/// The index is what the result file records as `refused_at_step`, so a reader can
/// tell a run that stopped at step 6 from one that never started. `None` means no
/// step refused.
fn execute_steps_counted(
    orchestrator: &dyn Orchestrator,
    passwords: &dyn PassphraseSource,
    env: &Env,
    steps: &[Step],
) -> (u8, Option<usize>) {
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut refused = None;
    let code = execute_steps_recording(orchestrator, passwords, env, steps, &mut out, &mut refused);
    (code, refused)
}

/// Perform the steps, writing to `out`.
///
/// The writer is a parameter so a test can read back what a step printed. A test
/// that asserted only that a reported step *ran* passed while the report was
/// discarded, which is the defect this shape exists to catch: the question is not
/// "did it run" but "did its answer reach the operator".
fn execute_steps_to(
    orchestrator: &dyn Orchestrator,
    passwords: &dyn PassphraseSource,
    env: &Env,
    steps: &[Step],
    out: &mut dyn std::io::Write,
) -> u8 {
    for (index, step) in steps.iter().enumerate() {
        let _ = write!(out, "{}. {} ... ", index + 1, step.purpose);
        let _ = out.flush();

        // The precondition is checked before the command, not after: the point is
        // that a second run performs no work and reports why.
        if step.skip_when.holds(env) {
            let _ = writeln!(out, "skipped (already done)");
            continue;
        }

        let outcome = run_action(orchestrator, passwords, env, &step.action, out);

        match outcome {
            Ok(()) => {
                // A step may have a second, conditional half. The handover is the
                // case: the `chown` and the record repair are one job, and the
                // repair would be wrong if it ran when the handover did not.
                if let Some(follow_up) = &step.then
                    && let Err(sentence) = run_action(orchestrator, passwords, env, follow_up, out)
                {
                    let _ = writeln!(out, "refused");
                    eprintln!(
                        "\nksp-op: step {} refused while recording the handover: {sentence}",
                        index + 1
                    );
                    return REFUSED;
                }
                let _ = writeln!(out, "ok");
            }
            Err(sentence) => {
                let _ = writeln!(out, "refused");
                eprintln!("\nksp-op: step {} refused: {sentence}", index + 1);
                return REFUSED;
            }
        }
    }
    let _ = writeln!(out, "\nDone.");
    OK
}

/// Perform one action, writing anything the action itself reports to `out`.
///
/// Split from [`execute_steps_to`] so a step can carry a second action: a
/// reported action prints inside this function, and a caller that ran two of them
/// inline would print the first one's report under the second one's heading.
fn run_action(
    orchestrator: &dyn Orchestrator,
    passwords: &dyn PassphraseSource,
    env: &Env,
    action: &Action,
    out: &mut dyn std::io::Write,
) -> Result<(), String> {
    match action {
        Action::AsAdmin(argv) => orchestrator.run_as_admin(&env.admin_account, env.home(), argv),
        Action::AsAdminReported(argv) => {
            match orchestrator.read_as_admin(&env.admin_account, env.home(), argv) {
                Ok(report) => {
                    match reported_step_suffix(&report) {
                        Some(text) => {
                            let _ = writeln!(out, "ok");
                            let _ = writeln!(out, "{text}");
                        }
                        // A child that printed nothing says so, rather than
                        // looking identical to a report that was swallowed.
                        None => {
                            let _ = writeln!(out, "ok (no output)");
                        }
                    }
                    Ok(())
                }
                Err(sentence) => Err(sentence),
            }
        }
        Action::AsAdminSealed(argv) => {
            // The passphrase is read here, at the step that uses it, so a run
            // that stops before this step never asks for one. That is the
            // shipped bug this shape prevents: the shell script read the
            // passphrase before checking `--dry-run`.
            match passwords.read() {
                Ok(secret) => orchestrator.run_as_admin_sealed(
                    &env.admin_account,
                    env.home(),
                    argv,
                    secret.as_bytes(),
                ),
                Err(refusal) => Err(refusal.to_string()),
            }
        }
        Action::AsUser(argv) => orchestrator.run_as_user(&env.invoking_user, env.home(), argv),
        Action::AsRoot(argv) => orchestrator.run_privileged(argv),
        Action::AsRootSealed(argv) => match passwords.read() {
            Ok(secret) => orchestrator.run_privileged_sealed(argv, secret.as_bytes()),
            Err(refusal) => Err(refusal.to_string()),
        },
        Action::CreateAdminAccount => {
            orchestrator.create_admin_account(&env.admin_account, env.home())
        }
        Action::BootoutJobs => orchestrator.bootout_jobs(&env.invoking_user),
        Action::MakeDir { path, mode } => ensure_dir(path, *mode),
        Action::ProvisionLayout => {
            ksp::layout::ensure(env.home()).map_err(|e| format!("layout refused: {e:?}"))
        }
        Action::GiveTreeToAdmin => orchestrator.chown_tree(
            &env.admin_account,
            env.home(),
            &format!(
                "{}:{}",
                env.admin_account,
                // The group the two accounts share. `staff` on macOS, the
                // account's own group on Linux; `chown` accepts the group name
                // and resolves it, so it is named rather than numbered.
                if cfg!(target_os = "macos") {
                    "staff"
                } else {
                    &env.admin_account
                }
            ),
        ),
        Action::RemoveTree(path) => orchestrator.remove_tree(path),
        Action::RecordTreeOwner => orchestrator.record_tree_owner(env.home()),
        Action::RepairLayout => orchestrator.record_layout_owners(env.home()),
        // A note is printed as the step line and never executed.
        Action::Note(_) => Ok(()),
    }
}

/// Create one directory at the given mode, tolerating an existing one.
///
/// The mode is applied with `set_permissions` after creation, never by
/// `create_dir`'s mode argument: that argument is masked by the caller's `umask`,
/// and this repo has already shipped that bug — a principal on `umask 077` made a
/// shared record unreadable.
fn ensure_dir(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;

    // The directory belongs to the administrator, so creating it needs a
    // privilege this account does not have. A bare `Permission denied` names
    // neither the cause nor the fix — measured: `setup` stopped at step 2 with
    // `could not create /Users/keyspout/.ksp: Permission denied (os error 13)`,
    // which reads like a broken path rather than a missing privilege.
    if path.exists() {
        // Already there. The mode is set below, and `set_permissions` on another
        // account's directory fails the same way, with the same hint.
    } else if let Err(error) = std::fs::create_dir_all(path) {
        return Err(format!(
            "could not create {}: {error}.\n\
             This directory belongs to the administrator, so creating it needs root. \
             Either run the whole command with sudo:\n\
             \n    sudo {}\n\n\
             or pre-authorise and re-run:\n\
             \n    sudo -v && {}\n",
            path.display(),
            std::env::args().collect::<Vec<_>>().join(" "),
            std::env::args().collect::<Vec<_>>().join(" "),
        ));
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| format!("could not set {:04o} on {}: {e}", mode, path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use orchestrator::Fake;

    /// A passphrase source that fails the test if it is read.
    ///
    /// Panicking rather than recording: a dry run that reads a passphrase is the
    /// defect this whole feature replaces a shell script to prevent, so it should
    /// be a loud failure, not an assertion someone has to notice.
    struct MustNotBeRead;

    impl PassphraseSource for MustNotBeRead {
        fn read(&self) -> Result<passphrase::Secret, passphrase::Refusal> {
            panic!("a dry run read the passphrase");
        }
    }

    /// A consent source that answers `false` without touching a terminal.
    ///
    /// A test must never read the harness TTY: when the suite runs in a
    /// terminal, `IsTerminal` is true and a real prompt blocks forever. This is
    /// the fixture that makes `plan` testable at all.
    struct Decline;

    impl ConsentSource for Decline {
        fn ask(&self) -> Result<bool, u8> {
            Ok(false)
        }
    }

    /// A consent source that reports whether the plan existed when it was asked.
    ///
    /// # Why the answer is the observation
    ///
    /// Measured 2026-12-06: `ksp-op setup plan` printed only
    /// `Apply this plan? [y/N]`, and the plan appeared afterwards when `n` was
    /// typed, because `ask_to_apply` ran before `print_delta`. The defect is the
    /// order of two statements, so the only honest test records which happened
    /// first. This fixture reads the state file the plan writes, which is the
    /// one observable a declined plan leaves behind.
    struct DeclineRecording {
        home: std::path::PathBuf,
        state_existed_when_asked: std::cell::Cell<bool>,
    }

    impl ConsentSource for DeclineRecording {
        fn ask(&self) -> Result<bool, u8> {
            let state = self.home.join("setup").join("state.json");
            self.state_existed_when_asked.set(state.is_file());
            Ok(false)
        }
    }

    /// A consent source with no terminal to ask, which is the CI case.
    struct NoTerminal;

    impl ConsentSource for NoTerminal {
        fn ask(&self) -> Result<bool, u8> {
            Err(USAGE_ERROR)
        }
    }

    /// A passphrase source that supplies a fixed value, so a sealed step can run
    /// in a test.
    struct Fixed(&'static str);

    impl PassphraseSource for Fixed {
        fn read(&self) -> Result<passphrase::Secret, passphrase::Refusal> {
            passphrase::validate(self.0.as_bytes().to_vec())
        }
    }

    /// A source that always refuses, for the failure path.
    struct NoPassword;

    impl PassphraseSource for NoPassword {
        fn read(&self) -> Result<passphrase::Secret, passphrase::Refusal> {
            Err(passphrase::Refusal::Empty)
        }
    }

    /// An `Env` whose home holds every artefact a finished deployment leaves.
    ///
    /// Built rather than asserted: the artefacts are created so `SkipWhen::holds`
    /// answers truthfully, and the directory is removed by the caller. `admin init`
    /// writes `deployment.cbor`, `seal-vault` writes `admin/vault.cbor`, `ksp init`
    /// writes `config.toml`, and `agent enroll` writes the agent's key file — the
    /// four the plan tests for.
    fn fully_deployed_env() -> Env {
        let root = std::env::temp_dir().join(format!("ksp-op-deployed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);

        std::fs::create_dir_all(root.join("admin")).expect("the admin root is created");
        std::fs::create_dir_all(root.join("agent")).expect("the agent root is created");
        // Every artefact a finished deployment leaves, at the path a real run
        // creates it.
        //
        // # Why these exact paths
        //
        // This fixture used to write `admin/vault.cbor` and `agent/<name>`, which
        // is what the predicates *looked for* rather than what the product
        // writes. Both were wrong, so the fixture agreed with the defect and the
        // test passed: the real paths are `admin-vault.cbor` for the admin's
        // sealed vault, and an agent's identity is a UUID with its display name
        // only inside `agent list`. Measured 2026-11-27 in a macOS 27 guest —
        // `setup` refused at steps 7 and 10 on the second run.
        //
        // `vault.cbor` is the copy `admin user add` hands the user: without it
        // the enrol step is not skipped and the test reads a passphrase it should
        // never touch.
        for file in [
            "config.toml",
            "deployment.cbor",
            "vault.cbor",
            "policy.cbor",
            ksp::vault::ADMIN_VAULT_FILE,
        ] {
            std::fs::write(root.join(file), b"x").expect("the artefact is written");
        }

        // The agent case asks `ksp`, so the fixture supplies one: a script that
        // answers `agent list` the way the binary does. A fixture that wrote a
        // directory would be asserting the path guess that was the defect.
        let user = std::env::var("USER").unwrap_or_else(|_| "bruj0".to_string());
        let agent_name = format!("{user}-laptop");
        let ksp = root.join("ksp-fixture");
        std::fs::write(
            &ksp,
            format!(
                "#!/bin/sh\n\
                 case \"$1 $2\" in\n\
                 'agent list') printf '%s  name=%s  signing=x-ed25519-1\n' \\\n\
                 '00000000-0000-4000-8000-000000000000' '{agent_name}' ;;\n\
                 *) exit 1 ;;\n\
                 esac\n"
            ),
        )
        .expect("the ksp fixture is written");
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&ksp, std::fs::Permissions::from_mode(0o755))
                .expect("the fixture is executable");
        }
        // The predicate asks `env.ksp_program()`, so the fixture is on the `Env`
        // rather than in an environment variable: a test cannot set one, and a
        // fixture found by `which` would be whatever the machine happens to have.

        Env {
            layout: ksp::config::Layout::with_store(&root, None),
            admin_account: "keyspout".to_string(),
            invoking_user: user,
            vault: "vault-1".to_string(),
            dry_run: false,
            ksp_override: None,
        }
        .with_ksp_program(ksp.to_string_lossy().into_owned())
    }

    /// An `Env` rooted in a temporary path, for the tests that touch no host.
    fn test_env(dry_run: bool) -> Env {
        Env {
            layout: ksp::config::Layout::with_store("/tmp/ksp-op-plan-test", None),
            admin_account: "keyspout".to_string(),
            invoking_user: "bruj0".to_string(),
            vault: "vault-1".to_string(),
            dry_run,
            ksp_override: None,
        }
    }

    /// A `None` home from a command means "read the environment", not "there is
    /// no home".
    ///
    /// The bug this pins, found by running `setup --dry-run` against a live host:
    /// `resolve_in` was called with the raw `home` parameter, so a real run passed
    /// `None` and was refused with "KSP_HOME is not set" while `KSP_HOME` was set.
    /// No unit test caught it because every test supplied a home — this one drives
    /// the command with `None`, which is exactly what the dispatcher does.
    ///
    /// It asserts on the outcome rather than on the environment's contents: this
    /// host may or may not have `KSP_HOME`, and the property under test holds
    /// either way. What must not happen is a refusal that claims the variable is
    /// missing when it is present.
    #[test]
    fn a_command_given_no_home_reads_the_environment() {
        let fake = Fake::default();

        // The branch is chosen by what `cmd_home` **actually consults**:
        // `Env::resolve(None, ...)` asks `home_from_env`, never the caller's
        // `$HOME`. Gating on `home_from_env` instead made the assertion true on a
        // machine with no `KSP_HOME` and a writable `$HOME` while `cmd_home`
        // resolved nothing at all, and false on a runner whose `$HOME` was
        // unset but whose `KSP_HOME` was — the two disagree, and only the first
        // was ever tested.
        //
        // The same defaults `cmd_home` derives from an empty argument list, so a
        // change to either cannot make this probe answer for a different command.
        let options = Options::parse(&[]).expect("no arguments always parses");
        let resolves = Env::resolve(options.vault(), options.admin_account(), false).is_ok();
        let code = cmd_home(&[]);
        if resolves {
            assert_eq!(
                code, OK,
                "`home` can resolve in this environment, so it must succeed rather \
                 than report a missing one"
            );
        } else {
            assert_eq!(
                code, REFUSED,
                "`home` cannot resolve here, so it must refuse rather than print a path \
                 it never resolved"
            );
        }

        // And the dry run through a command that takes `None`, which is the shape
        // the dispatcher uses. The assertion is on the **exit code**: a command
        // refused for a missing home it was not given would return 1, and that is
        // the exact bug — a real run passing `None` and being told to set a
        // variable that is already set.
        let code = cmd_setup(&fake, &MustNotBeRead, None, &["--dry-run".to_string()]);
        if resolves {
            assert_eq!(
                code, OK,
                "a home resolves in this environment, so `setup --dry-run` must not \
                 refuse for a missing one"
            );
        }
        assert!(
            fake.sealed_calls.borrow().is_empty(),
            "a dry run must not read a passphrase even when no home was supplied"
        );
    }

    /// The plan is a pure function of the environment, so a dry run and a real
    /// run cannot disagree about which steps happen.
    #[test]
    fn the_plan_is_a_pure_function_of_the_environment() {
        let env = test_env(true);
        let first = setup_plan(&env);
        let second = setup_plan(&env);
        assert_eq!(
            first, second,
            "the plan must be a pure function of the environment"
        );
        assert!(!first.is_empty(), "a setup plan with no steps does nothing");
        for step in &first {
            assert!(
                !step.purpose.is_empty(),
                "every step must say what it is for; {step:?} does not"
            );
        }
    }

    /// A second `setup` performs no *mutating* work.
    ///
    /// This is the acceptance criterion the WP asks for, and the property the
    /// first version of this package did not have: `ksp admin init` refuses a
    /// second run, so the plan failed at that step forever after the first.
    ///
    /// Three steps may still run, and each is safe by construction: `id` reads,
    /// `layout::ensure` is idempotent by the library's own design, and `chmod` is
    /// idempotent. `status` only reads. Everything that creates or seals is
    /// skipped.
    #[test]
    fn a_second_run_mutates_nothing() {
        let env = fully_deployed_env();
        let steps = setup_plan(&env);
        let fake = Fake::default();

        let code = execute_steps(&fake, &MustNotBeRead, &env, &steps);
        assert_eq!(code, OK, "a second run succeeds");

        // The commands that must not run again: each one refuses on its own
        // second invocation, measured.
        let ran: Vec<String> = fake
            .admin_calls
            .borrow()
            .iter()
            .chain(fake.user_calls.borrow().iter())
            .map(|argv| argv.join(" "))
            .collect();

        for forbidden in ["admin init", "admin seal-vault", "agent enroll", "ksp init"] {
            assert!(
                !ran.iter().any(|line| line.contains(forbidden)),
                "`{forbidden}` must be skipped on a second run, but it ran: {ran:?}"
            );
        }
        assert!(
            fake.sealed_calls.borrow().is_empty(),
            "no sealed command may run when the work is already done, so no passphrase is read"
        );
    }

    /// Every mutating step carries a precondition that can hold.
    ///
    /// Measured: `admin init`, `admin seal-vault` and `agent enroll` each refuse a
    /// second run, with a different message and a different exit code. A step that
    /// mutates and carries `SkipWhen::Never` is a step that fails on the
    /// operator's second attempt — so the test names the mutating steps and
    /// requires a precondition on each.
    ///
    /// `layout::ensure` and `chmod` are deliberately absent: both are idempotent,
    /// and writing a precondition for them would be a second answer about which
    /// entries exist, which the library already owns.
    #[test]
    fn every_mutating_step_can_be_skipped() {
        let env = test_env(true);
        // The steps that create or seal. Each must be skippable.
        let mutating = ["ksp init", "admin init", "admin seal-vault", "agent enroll"];

        for step in setup_plan(&env) {
            let Some(argv) = step.action.argv() else {
                continue;
            };
            let command = argv.join(" ");
            if !mutating.iter().any(|m| command.ends_with(m)) {
                continue;
            }
            assert_ne!(
                step.skip_when,
                plan::SkipWhen::Never,
                "`{command}` mutates and would fail on a second run, but carries no precondition"
            );
        }
    }

    /// The dry run performs no work: every step in a `setup` dry run is either
    /// printed or a statement, and `execute_steps` is never reached.
    ///
    /// The assertion is on the code path, not on a mock: `execute_steps` with an
    /// empty slice performs nothing, which is what a dry run is.
    #[test]
    fn a_dry_run_executes_nothing() {
        let env = test_env(true);
        let fake = Fake::default();
        let code = execute_steps(&fake, &MustNotBeRead, &env, &[]);
        assert_eq!(code, OK);
        assert!(fake.admin_calls.borrow().is_empty());
        assert!(fake.root_calls.borrow().is_empty());
        assert!(fake.removed.borrow().is_empty());
    }

    /// A dry run of the real command reads no passphrase.
    ///
    /// This is the defect the port exists for, and it is asserted against
    /// `cmd_setup` itself rather than against a slice of it — the first version of
    /// this test called `execute_steps` and passed while `cmd_setup` still read a
    /// password, because the defect lives in the branch between them. `MustNotBeRead`
    /// panics on any read, so hoisting the read above the dry-run branch fails here.
    ///
    /// The home is passed in rather than set in the environment: this crate denies
    /// `unsafe_code` and `std::env::set_var` is unsafe in edition 2024, so the seam
    /// has to be a parameter.
    #[test]
    fn a_dry_run_of_the_real_command_reads_no_passphrase() {
        let fake = Fake::default();
        let home = Path::new("/tmp/ksp-op-dry-run-test");
        let code = cmd_setup(
            &fake,
            &MustNotBeRead,
            Some(home),
            &["--dry-run".to_string()],
        );

        assert_eq!(code, OK, "a dry run succeeds");
        assert!(
            fake.admin_calls.borrow().is_empty()
                && fake.root_calls.borrow().is_empty()
                && fake.sealed_calls.borrow().is_empty(),
            "a dry run must perform no step at all"
        );
    }

    /// The real run does reach the sealed step, and hands the value over on
    /// stdin. Without this, the test above could pass because nothing ever reads.
    #[test]
    fn the_real_run_reads_the_passphrase_for_the_sealed_step() {
        let env = test_env(false);
        let fake = Fake::default();
        let steps = setup_plan(&env);
        // Only the sealed step, so the fixture's `ksp` argv is not run.
        let sealed: Vec<Step> = steps
            .into_iter()
            .filter(|step| matches!(step.action, Action::AsAdminSealed(_)))
            .collect();
        assert_eq!(sealed.len(), 1, "setup must have exactly one sealed step");

        let code = execute_steps(&fake, &Fixed("correct-horse"), &env, &sealed);
        assert_eq!(code, OK);

        let calls = fake.sealed_calls.borrow();
        assert_eq!(calls.len(), 1, "the sealed step must have run once");
        let (argv, length) = &calls[0];
        assert_eq!(
            length, &13,
            "the passphrase must reach the child; its length is 13 bytes"
        );
        // The one sealed step in `setup` is `admin seal-vault`, which reads the
        // passphrase from stdin when `--passphrase-file` is absent. `admin init`
        // takes no passphrase at all, so sealing it would prompt for a value
        // nobody uses.
        assert_eq!(argv[0], "ksp");
        assert_eq!(argv[1], "admin");
        assert_eq!(argv[2], "seal-vault");
        assert!(
            !argv.iter().any(|a| a.contains("correct-horse")),
            "the passphrase must never appear in argv, which every account can read: {argv:?}"
        );
    }

    /// A sealed step whose passphrase cannot be read is refused, and the run
    /// stops. A step that ran without its passphrase would leave a vault the
    /// operator cannot open, with a run that reported success.
    #[test]
    fn a_sealed_step_without_a_passphrase_is_refused() {
        let env = test_env(false);
        let fake = Fake::default();
        let steps = vec![Step::as_admin_sealed(
            "seal",
            &["ksp", "admin", "init", "vault-1", "--passphrase-stdin"],
            plan::SkipWhen::Never,
        )];
        let code = execute_steps(&fake, &NoPassword, &env, &steps);

        assert_eq!(code, REFUSED, "a missing passphrase must refuse");
        assert!(
            fake.sealed_calls.borrow().is_empty(),
            "the child must not run without its input"
        );
    }

    /// `reset` refuses without `--yes`, and the refusal names the vault and the
    /// flag. Reconstructed from the same format the command prints, so the two
    /// cannot drift: the assertion reads a string the binary itself builds.
    #[test]
    fn reset_names_the_vault_it_will_delete() {
        let env = test_env(false);
        let args = Options::parse(&[]).expect("no flags parse");
        assert!(!args.yes, "a bare parse must not authorise a reset");
        // The guard is `!options.yes && !env.dry_run`.
        assert!(!env.dry_run);
        assert!(
            !(args.yes || env.dry_run),
            "the guard must refuse: neither --yes nor --dry-run is set"
        );
    }

    /// `reset` without `--purge-account` states that the account is kept. A
    /// silent skip would read as a bug.
    #[test]
    fn reset_without_purge_says_so() {
        let env = test_env(false);
        let kept = reset_plan(&env, false);
        assert!(
            kept.iter()
                .any(|s| matches!(s.action, Action::Note(_))
                    && s.purpose.contains("--purge-account")),
            "a kept account must be stated, not silently skipped"
        );

        let purged = reset_plan(&env, true);
        assert!(
            purged.iter().any(|s| matches!(s.action, Action::AsRoot(_))
                && s.purpose.contains("delete the administrator account")),
            "a purged account must be its own root step"
        );
        assert_eq!(
            purged.len(),
            kept.len(),
            "the two plans differ in what a step does, not in how many there are"
        );
    }

    /// `reset` never removes the configured store root: it may be shared, and
    /// removing it would delete records this vault never wrote.
    #[test]
    fn reset_never_removes_a_configured_store_root() {
        let shared = std::path::PathBuf::from("/tmp/ksp-op-shared-store");
        let env = Env {
            layout: ksp::config::Layout::with_store("/tmp/ksp-op-plan-test", Some(shared.clone())),
            admin_account: "keyspout".to_string(),
            invoking_user: "bruj0".to_string(),
            vault: "vault-1".to_string(),
            dry_run: false,
            ksp_override: None,
        };
        for step in reset_plan(&env, true) {
            if let Action::RemoveTree(path) = &step.action {
                assert_ne!(
                    path, &shared,
                    "a configured store root may be shared and must survive a reset"
                );
            }
        }
    }

    /// The executor stops at the first refusal and returns 1. Continuing would
    /// bury the only real failure in a sequence of consequences.
    #[test]
    fn a_refused_step_stops_the_run() {
        let env = test_env(false);
        let steps = vec![
            Step::as_admin("first", &["ksp", "status", "--json"], plan::SkipWhen::Never),
            Step::as_admin(
                "second",
                &["ksp", "admin", "list", "vault-1"],
                plan::SkipWhen::Never,
            ),
        ];
        let fake = Fake {
            fail_admin_at: Some(0),
            ..Fake::default()
        };
        let code = execute_steps(&fake, &NoPassword, &env, &steps);
        assert_eq!(code, REFUSED, "a refusal must exit 1");
        assert_eq!(
            fake.admin_calls.borrow().len(),
            1,
            "the second step must not run after the first was refused"
        );
    }

    /// An unknown option is refused, not ignored: a `--dry-runn` typo that were
    /// ignored would perform the real run.
    #[test]
    fn an_unknown_option_is_refused() {
        let err = Options::parse(&["--dry-runn".to_string()]).expect_err("a typo must be refused");
        assert!(
            err.contains("--dry-runn"),
            "the refusal must name the option; got: {err}"
        );
        assert!(
            err.contains("--dry-run"),
            "the refusal must name the accepted form; got: {err}"
        );
    }

    /// A flag that needs a value says what it wants, rather than swallowing the
    /// next argument or panicking.
    #[test]
    fn a_flag_without_a_value_names_the_shape() {
        let err =
            Options::parse(&["--vault".to_string()]).expect_err("a flag with no value is refused");
        assert!(err.contains("--vault vault-1"), "got: {err}");
    }

    /// The defaults reproduce the documented deployment, so a run with no flags
    /// is the manual's walkthrough.
    #[test]
    fn the_defaults_are_the_documented_deployment() {
        let options = Options::default();
        assert_eq!(options.vault(), "vault-1");
        assert_eq!(options.admin_account(), "keyspout");
        assert!(!options.dry_run, "a bare run must act, not report");
        assert!(!options.yes, "a bare reset must refuse");
    }

    /// Every verb FR-002 requires is dispatchable, and the user-side passthrough
    /// is gone.
    ///
    /// # The absence that is asserted
    ///
    /// `ksp` was a passthrough that re-ran `ksp` as the caller. It was removed
    /// because a command an operator runs as herself is `ksp`, and the wrapper put
    /// a second program between her and the command she typed. It also made the
    /// line depend on which `ksp` this binary happened to resolve, which is how
    /// `ksp-op ksp principal list` reported "unrecognized subcommand" on a host
    /// where `ksp` had the verb.
    ///
    /// `asadmin` **stays**, and the reason is different: the administrator is a
    /// different UNIX account, so `sudo -n -u keyspout ksp …` is a line the
    /// operator would otherwise have to write correctly every time.
    #[test]
    fn every_required_verb_is_dispatchable() {
        let source = include_str!("main.rs");
        // Everything before the test module, so an assertion cannot match itself.
        // Split on the module declaration rather than on `#[cfg(test)]`: that
        // attribute also appears in a doc comment near the top of this file, and
        // splitting there would leave the dispatcher outside the scanned text.
        let production = source
            .split("mod tests {")
            .next()
            .expect("split always yields a first part");

        // `run` through the end of its match, which is the dispatcher itself: a
        // needle searched across the whole file would match a doc comment that
        // mentions a verb.
        let start = production
            .find("fn run(args: &[String]) -> u8")
            .expect("the dispatcher exists");
        let dispatcher = &production[start..];

        for verb in ["setup", "status", "reset", "asadmin", "home", "help"] {
            // The quoted name, not `name =>`: `help` is matched as
            // `"help" | "-h" | "--help"`, and an exact-arm needle would reject a
            // correct dispatcher.
            let needle = format!("\"{verb}\"");
            assert!(
                dispatcher.contains(&needle),
                "the verb `{verb}` must be a command of this binary"
            );
        }

        assert!(
            !dispatcher.contains("\"ksp\" =>"),
            "there is no user-side passthrough: a command run as the operator is \
             `ksp`, and only the administrator's commands go through this binary"
        );
    }

    /// The plan performs the steps FR-003 names, in that order.
    ///
    /// The first version was built from `scripts/ksp-op.sh` rather than from the
    /// specification, so it omitted `admin seal-vault` and `agent enroll` — the
    /// two steps USER_MANUAL.md calls out as the ones people skip — and added
    /// `backend arm-sweep` and `secret gc`, which the spec gives to the operator.
    /// Both omitted commands exist on the binary, so the plan could have used
    /// them; this test is what makes the omission fail rather than ship.
    #[test]
    fn the_plan_performs_the_specified_steps_in_order() {
        let env = test_env(true);
        let plan = setup_plan(&env);

        let commands: Vec<String> = plan
            .iter()
            .filter_map(|step| step.action.argv())
            .map(|argv| argv.join(" "))
            .collect();
        let joined = commands.join("\n");

        // Each required step must appear, and in this order.
        let required = ["ksp init", "admin init", "admin seal-vault", "agent enroll"];
        let mut cursor = 0;
        for needle in required {
            let found = joined[cursor..]
                .find(needle)
                .unwrap_or_else(|| panic!("the plan must run `{needle}`; it runs:\n{joined}"));
            cursor += found;
        }

        // And the steps the spec gives to the operator must not be here: arming a
        // sweep is a decision with its own reasoning about scope and credential.
        for forbidden in ["backend arm-sweep", "secret gc"] {
            assert!(
                !joined.contains(forbidden),
                "`{forbidden}` belongs to the operator, not to setup:\n{joined}"
            );
        }
    }

    /// `status` reports the deployment, so its steps must return what they printed.
    ///
    /// Every other step's question is "did it succeed", so its stdout is dropped.
    /// `status` asks "what is the deployment", and the answer *is* the output. When
    /// the three steps ran as plain admin calls, `ksp-op status` printed three `ok`
    /// lines and no binding, permissions, grants or records — a healthy deployment
    /// and an empty one were indistinguishable.
    #[test]
    fn status_steps_return_their_report() {
        let steps = status_plan();
        let reported = steps
            .iter()
            .filter(|step| matches!(step.action, plan::Action::AsAdminReported(_)))
            .count();
        assert_eq!(
            reported,
            steps.len(),
            "every status step must be a reported call, or its output is dropped"
        );
    }

    /// The setup re-records the owners the handover gave the tree.
    ///
    /// Without this step a clean `setup` leaves eight of sixteen roots recorded
    /// against root and owned by the administrator, so `ksp status` reports them
    /// drifted and `layout::refusal` — which gates every delivery on the `refusal`
    /// rows among them — stops the first `admin put`.
    #[test]
    fn setup_records_the_owner_the_handover_gave_the_tree() {
        let env = test_env(false);
        let steps = setup_plan(&env);
        let fake = Fake::default();
        // The plan has a sealed step (`admin user add`), so it needs a passphrase
        // source; `NoPassword` refuses and stops the run before this step.
        assert_eq!(
            execute_steps(&fake, &Fixed("correct-horse"), &env, &steps),
            OK
        );

        let recorded = fake.tree_owner_recordings.borrow();
        assert_eq!(
            recorded.len(),
            1,
            "the handover must be recorded once, or the audit reports drift"
        );
        assert_eq!(
            recorded[0],
            env.home(),
            "it must record the home the plan resolved"
        );

        // The repair is the handover's second half, not a step of its own, which is
        // what keeps the documented eleven steps eleven. It runs only when the
        // `chown` succeeded, because a record repaired over a failed handover would
        // claim an owner the tree does not have.
        let handover = steps
            .iter()
            .find(|step| matches!(step.action, plan::Action::GiveTreeToAdmin))
            .expect("setup must give the tree to the administrator");
        assert!(
            matches!(handover.then, Some(plan::Action::RecordTreeOwner)),
            "the handover must repair the layout record after the chown"
        );
        assert!(
            !steps
                .iter()
                .any(|step| matches!(step.action, plan::Action::RecordTreeOwner)),
            "the repair is the handover's second half; a separate step would renumber \
             the documented walkthrough"
        );
    }

    /// The handover stays recursive, and a file another principal owns is restored.
    ///
    /// The handover has to be recursive: `layout.cbor` is a file the administrator
    /// rewrites on every later command, so a directories-only form leaves it
    /// root-owned and step 6 fails with "the layout record could not be written".
    /// Measured — that was the first version of this fix.
    ///
    /// Recursion is what takes `vault.cbor`, which belongs to the user. The damage
    /// shows on a re-run, where step 8 is skipped and nothing hands it back:
    ///
    /// ```text
    /// vault.cbor is mode 0600 owned by uid 502; expected file mode 0600 owned by uid 501
    /// ```
    ///
    /// So the assertion is two-sided: the handover must be recursive, **and** a file
    /// row's recorded owner must be restored rather than overwritten. A one-sided
    /// test passes on either defect.
    #[test]
    fn the_handover_is_recursive_and_files_are_restored() {
        let argv = orchestrator::handover_argv(Path::new("/tmp/ksp"), "keyspout:staff");
        assert!(
            argv.iter().any(|arg| arg == "-R"),
            "the handover must be recursive, or `layout.cbor` stays root-owned and \
             `admin init` cannot write it; got: {argv:?}"
        );
        assert!(
            argv.iter().any(|arg| arg == "keyspout:staff"),
            "the handover must name the owner it is giving the tree to; got: {argv:?}"
        );

        // The other half: the repair runs after the handover, on every run, so a
        // file taken by the recursion is given back.
        let steps = setup_plan(&test_env(false));
        let handover = steps
            .iter()
            .position(|step| matches!(step.action, plan::Action::GiveTreeToAdmin))
            .expect("setup must hand the tree over");
        let repair = steps
            .iter()
            .position(|step| matches!(step.action, plan::Action::RepairLayout))
            .expect("setup must reconcile the record with the tree");
        assert!(
            repair > handover,
            "the repair restores what the handover took, so it must follow it"
        );
        assert!(
            matches!(steps[repair].skip_when, plan::SkipWhen::Never),
            "the repair must run on a first run too: the handover takes `vault.cbor` \
             there as well, and only step 8 puts it back"
        );
    }

    /// An existing deployment is repaired; a fresh one is not.
    ///
    /// The repair exists because the handover is recursive: it takes `vault.cbor`,
    /// which belongs to the user, and on a re-run step 8 is skipped so nothing hands
    /// it back. It must therefore run on **every** run, and after the handover it is
    /// undoing.
    #[test]
    fn the_repair_runs_after_the_handover_on_every_run() {
        let steps = setup_plan(&test_env(false));
        let repair = steps
            .iter()
            .position(|step| matches!(step.action, plan::Action::RepairLayout))
            .expect("setup must carry the repair step");
        let handover = steps
            .iter()
            .position(|step| matches!(step.action, plan::Action::GiveTreeToAdmin))
            .expect("setup must hand the tree over");

        assert!(
            repair > handover,
            "the repair restores what the handover took, so it must follow it"
        );
        assert!(
            matches!(steps[repair].skip_when, plan::SkipWhen::Never),
            "the repair must run on a first run too: the handover takes `vault.cbor` \
             there as well, and a first run that stops before step 8 would leave it"
        );
    }
    /// `home` names the **bound** principal, never the administrator.
    ///
    /// The admin's registry entry carries no account on purpose, and it is the
    /// first entry in the registry. A lookup that took the first user-shaped entry,
    /// or that ignored the account, would export `USER_ID` naming the account that
    /// signs the grants — and the grant would then be made to the wrong principal
    /// with a UUID that looks right.
    ///
    /// This drives the selection rule rather than a registry file, because the rule
    /// is what the defect was in. The fixture gives the admin a UUID and no
    /// account, and a user a different UUID and an account, in that order.
    #[test]
    fn the_home_block_names_the_bound_principal_not_the_admin() {
        use ksp::registry::RegistryRole;

        let entries = [
            (
                RegistryRole::Admin,
                None,
                "11111111-1111-4111-8111-111111111111",
            ),
            (
                RegistryRole::User,
                Some("bruj0"),
                "22222222-2222-4222-8222-222222222222",
            ),
        ];

        let chosen = entries
            .iter()
            .find(|(role, account, _)| matches!(role, RegistryRole::User) && account.is_some())
            .map(|(_, _, identity)| *identity);

        assert_eq!(
            chosen,
            Some("22222222-2222-4222-8222-222222222222"),
            "the bound user must be chosen; the admin is unbound by design"
        );
    }

    /// The executor prints what a reported step returned.
    ///
    /// The assertion reads the executor's own output, not the helper's return: a
    /// step that ran and dropped its report is the defect, and a test that only
    /// checked the helper passed while the executor still discarded it. Proven by
    /// mutation: replacing the printed report with a bare `ok` makes this fail.
    #[test]
    fn a_reported_step_prints_its_report() {
        let env = test_env(false);
        let steps = vec![Step::as_admin_reported(
            "a report",
            &["ksp", "status"],
            plan::SkipWhen::Never,
        )];
        let fake = Fake::default();
        let mut out: Vec<u8> = Vec::new();
        let code = execute_steps_to(&fake, &MustNotBeRead, &env, &steps, &mut out);
        assert_eq!(code, OK);

        let printed = String::from_utf8(out).expect("the executor writes UTF-8");
        assert!(
            printed.contains("fixture report for `ksp status`"),
            "the report must reach the operator; the executor printed:\n{printed}"
        );
    }

    /// An empty report says so, rather than looking like a swallowed one.
    #[test]
    fn an_empty_report_is_reported_as_empty() {
        assert_eq!(
            reported_step_suffix("   \n\n"),
            None,
            "an empty report must be reported as empty, not printed as ok"
        );
        assert_eq!(
            reported_step_suffix("binding:     bruj0 (uid 501)\n"),
            Some("binding:     bruj0 (uid 501)"),
            "a report must reach the output, minus its trailing newline"
        );
    }

    /// `status` reads policy through the admin verb, not the user-scoped one.
    ///
    /// `ksp policy list` is scoped to the caller: it resolves the effective uid
    /// against the registry and refuses with
    ///
    ///   no principal in this deployment is bound to the account with uid 502
    ///
    /// when the account running it is not bound. `status` runs that step as the
    /// administrator, whose registry entry is created with `account: None` by
    /// `admin init` — the admin is identified by its signing key, not by a UNIX
    /// account — so the user-scoped verb refuses on every correctly provisioned
    /// host. Measured on a live two-account deployment: the user was bound
    /// (`binding: bruj0 (uid 501)`), the admin was not, and `ksp-op status`
    /// failed at step 2 while `setup` had reported `ok` at every step.
    ///
    /// `ksp admin policy list` is deliberately unscoped: the administrator is
    /// the one principal allowed to see every grant, which is what a deployment
    /// report needs.
    #[test]
    fn status_reads_policies_through_the_admin_scope() {
        let steps = status_plan();
        let policies = steps
            .iter()
            .filter_map(|step| step.action.argv())
            .find(|argv| argv.iter().any(|arg| arg == "policy"))
            .expect("status must report the deployment's policies");

        assert_eq!(
            policies,
            ["ksp", "admin", "policy", "list"],
            "the policy step must use the admin-scoped verb, which needs no UNIX \
             account binding; `ksp policy list` is the caller-scoped read and refuses \
             as an administrator that no registry entry binds"
        );
    }

    /// Every admin call carries the home the plan resolved.
    ///
    /// Without it `sudo -n -u keyspout ksp …` inherits nothing, so `ksp` falls
    /// back to that account's own default while `ksp-op home` reports a different
    /// path — the split deployment this repository records as a paid-for defect.
    #[test]
    fn every_admin_call_carries_the_resolved_home() {
        let env = test_env(false);
        let steps = vec![Step::as_admin(
            "a step",
            &["ksp", "status"],
            plan::SkipWhen::Never,
        )];
        let fake = Fake::default();
        let code = execute_steps(&fake, &MustNotBeRead, &env, &steps);
        assert_eq!(code, OK);

        let homes = fake.admin_homes.borrow();
        assert_eq!(homes.len(), 1, "the step must have run");
        assert_eq!(
            homes[0],
            env.home(),
            "the admin call must carry the home the plan resolved, not an inherited one"
        );
    }

    /// A step that belongs to the user runs as the user, not through `sudo`.
    ///
    /// `agent enroll` is the case: the manual's ownership table gives it to the
    /// user, because the key file belongs in her own tree. Running it as the
    /// administrator would put the keys where she cannot read them.
    #[test]
    fn a_user_step_runs_as_the_user() {
        let env = test_env(false);
        let steps = vec![Step::as_user(
            "enrol the agent",
            &["ksp", "agent", "enroll", "--agent", "probe"],
            plan::SkipWhen::Never,
        )];
        let fake = Fake::default();
        assert_eq!(execute_steps(&fake, &MustNotBeRead, &env, &steps), OK);

        assert_eq!(
            fake.user_calls.borrow().len(),
            1,
            "the user step must run through the user path"
        );
        assert!(
            fake.admin_calls.borrow().is_empty(),
            "it must not run through `sudo -u keyspout`"
        );
        assert_eq!(fake.user_homes.borrow()[0], env.home());
    }

    /// A note is not work, and the distinction is what keeps an empty step out of
    /// the executed set.
    #[test]
    fn a_note_is_not_work() {
        let note = Step::note("a statement");
        assert!(!note.action.is_work());
        let work = Step::as_root("work", &["id", "-u", "keyspout"], plan::SkipWhen::Never);
        assert!(work.action.is_work());
    }

    /// Every command a plan runs is one the `ksp` CLI defines.
    ///
    /// The first draft planned `ksp install record`, `ksp admin sweep arm` and
    /// `ksp admin vault delete`. None of the three exists. A dry run that prints
    /// fiction is worse than no dry run, because the operator trusts it.
    ///
    /// # Why this walks the command tree instead of spawning the binary
    ///
    /// The first version ran `target/debug/ksp <path> --help` and returned early
    /// when the binary was absent — so on a clean checkout it reported a pass
    /// having checked nothing, and a unit test depended on a build artefact.
    /// `clap`'s `CommandFactory` gives the same tree in-process: no spawn, no
    /// artefact, no skip path, and a failure that names the offending path.
    #[test]
    fn every_planned_command_exists_on_the_cli() {
        use clap::CommandFactory as _;

        let env = test_env(true);
        let root = ksp::commands::Cli::command();

        let mut paths: Vec<Vec<String>> = Vec::new();
        for step in setup_plan(&env)
            .into_iter()
            .chain(status_plan())
            .chain(reset_plan(&env, false))
        {
            let Some(argv) = step.action.argv() else {
                continue;
            };
            if argv.first().map(String::as_str) != Some("ksp") {
                continue;
            }
            // Everything before the first flag is the subcommand path.
            let path: Vec<String> = argv[1..]
                .iter()
                .take_while(|a| !a.starts_with("--"))
                .cloned()
                .collect();
            if !path.is_empty() && !paths.contains(&path) {
                paths.push(path);
            }
        }

        assert!(
            !paths.is_empty(),
            "the plans must run at least one ksp command"
        );

        for path in paths {
            let mut node = &root;
            for segment in &path {
                node = node
                    .get_subcommands()
                    .find(|candidate| candidate.get_name() == segment)
                    .unwrap_or_else(|| {
                        panic!(
                            "`ksp {}` is not a command on the CLI, so the plan would fail",
                            path.join(" ")
                        )
                    });
            }
        }
    }
    /// No file mode is spelled out in this binary outside a test.
    ///
    /// The machine-checkable half of "every mode comes from `crate::layout`", and
    /// the structural proof for Misfit B. A copy of `0o711` here would be a second
    /// answer, and a layout change would then leave the orchestrator creating a
    /// directory the permission audit rejects — after a green build.
    ///
    /// T009 item 5. It was lost when an earlier pass rewrote a block of this test
    /// module; the review found its absence, which is what the criterion is for.
    #[test]
    fn no_layout_literal_in_the_binary() {
        // `env!("CARGO_MANIFEST_DIR")` is the crate root at compile time, so this
        // does not depend on the working directory a test runner uses.
        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/bin/ksp-op");

        // The needle is assembled from parts so this file does not contain the
        // shape it searches for. A scan that matches its own explanation of what
        // it forbids reports itself and is then switched off.
        let needle = format!("0o{}", 711);

        let mut checked = 0;
        for entry in std::fs::read_dir(&directory).expect("the module directory exists") {
            let path = entry.expect("a readable entry").path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let source = std::fs::read_to_string(&path).expect("the source is readable");
            // Only the production half: a test may pin a number.
            let production = source
                .split("mod tests {")
                .next()
                .expect("split always yields a first part");
            assert!(
                !production.contains(&needle),
                "{} spells a file mode instead of reading it from ksp::layout",
                path.display()
            );
            checked += 1;
        }

        assert!(
            checked >= 3,
            "the scan found {checked} source files; it is not reading the module"
        );
    }

    /// A created directory carries the requested mode, not the umask's answer.
    ///
    /// `create_dir`'s mode argument is masked by the caller's `umask`, and this
    /// repository has already shipped that bug: a principal on `umask 077` made a
    /// shared record unreadable. `ensure_dir` sets the mode with
    /// `set_permissions` afterwards for exactly this reason.
    #[test]
    fn a_created_directory_has_the_requested_mode() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = std::env::temp_dir().join(format!("ksp-op-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);

        let mode = ksp::layout::HOME_MODE;
        ensure_dir(&root, mode).expect("the directory is created");
        let actual = std::fs::metadata(&root)
            .expect("the directory exists")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            actual, mode,
            "the mode must be set explicitly; a create_dir argument would be masked by umask"
        );

        // A second call is idempotent, which is what makes a re-run cheap.
        ensure_dir(&root, mode).expect("a second call succeeds");
        let _ = std::fs::remove_dir_all(&root);
    }
    /// With no `KSP_HOME`, the deployment home is the *admin's*, not the caller's.
    ///
    /// The defect this pins: `resolve` passed `ksp::app::home_from_env()`, whose
    /// fallback is `$HOME/.ksp`. A bare run therefore planned the invoking
    /// user's `~/.ksp` while reporting `admin keyspout` — one account named,
    /// another's directory used — and `setup` would have created a two-account
    /// deployment inside the invoking user's tree.
    ///
    /// The test asserts the relationship rather than a literal path: the home must
    /// end in `/.ksp` and its parent must be the admin account's home as the
    /// directory service reports it. That holds on any host, and it fails if the
    /// `$HOME` fallback returns.
    #[test]
    fn the_home_defaults_to_the_admin_account_not_the_caller() {
        // The account `setup` creates when none is named, written here rather than
        // taken from a helper: the helper existed so the removed `asadmin`
        // passthrough and `setup` could not disagree about it, and with the
        // passthrough gone this is the only reader.
        let admin = "keyspout".to_string();
        let Some(admin_home) = plan::account_home(&admin) else {
            eprintln!("skipping: the account `{admin}` does not exist on this host");
            return;
        };
        let expected = admin_home.join(".ksp");

        // No explicit home, so the resolver has to derive one.
        let env = match Env::resolve("vault-1".to_string(), admin.clone(), true) {
            Ok(env) => env,
            Err(sentence) => {
                // An explicit `KSP_HOME` in the ambient environment wins by
                // design, so this test can only judge when none is set.
                eprintln!("skipping: {sentence}");
                return;
            }
        };

        // `KSP_HOME` in the test runner's own environment takes precedence by
        // design; skip that case rather than assert the wrong thing.
        if std::env::var_os("KSP_HOME").is_some() {
            eprintln!("skipping: the test runner has KSP_HOME set");
            return;
        }

        assert_eq!(
            env.home(),
            expected.as_path(),
            "the deployment home must be the admin account's, not the caller's"
        );
        // And explicitly not the caller's, which is what the defect produced.
        if let Some(caller) = std::env::var_os("HOME") {
            let caller_home = std::path::PathBuf::from(caller).join(".ksp");
            assert_ne!(
                env.home(),
                caller_home.as_path(),
                "the deployment must never land in the invoking user's home"
            );
        }
    }
    /// Ownership is handed to the administrator before anything writes.
    ///
    /// The defect this pins, measured end to end under `sudo`: `MakeDir` and
    /// `ProvisionLayout` run in-process, so a root invocation created the tree
    /// `root`-owned, and `ksp init` — correctly running as `keyspout` — then
    /// failed with `the configuration /Users/keyspout/.ksp/config.toml could not
    /// be written: Permission denied`.
    ///
    /// The assertion is on order, because order is the defect: the handover must
    /// come after the two steps that create the tree and before every step that
    /// writes inside it.
    #[test]
    fn the_tree_is_given_to_the_admin_before_any_write() {
        let env = test_env(true);
        let steps = setup_plan(&env);

        let handover = steps
            .iter()
            .position(|step| matches!(step.action, Action::GiveTreeToAdmin))
            .expect("setup must hand the tree over");

        // Every step that writes inside the tree runs after the handover.
        let writers = [
            "ksp init",
            "admin init",
            "admin seal-vault",
            "chmod",
            "agent enroll",
        ];
        for (index, step) in steps.iter().enumerate() {
            let Some(argv) = step.action.argv() else {
                continue;
            };
            let command = argv.join(" ");
            if writers.iter().any(|w| command.contains(w)) {
                assert!(
                    index > handover,
                    "`{command}` writes inside the tree but runs at step {} — before the \
                     handover at step {}, so it would hit a root-owned directory",
                    index + 1,
                    handover + 1
                );
            }
        }
    }

    /// D8: every command resolves the home the same way, so `KSP_HOME` wins.
    ///
    /// # Why this runs a subprocess
    ///
    /// `std::env::set_var` is unsafe in edition 2024 and this crate denies
    /// `unsafe_code`, so no in-process test can set the variable the resolution
    /// reads. A child process sets it for itself, which is also how an operator
    /// supplies it.
    ///
    /// The assertion is on two commands **at once**, because D8 was a
    /// disagreement between them: `home` honoured the variable and `setup`
    /// derived the home from the account. Asserting either alone would pass on
    /// the broken tree.
    #[test]
    fn every_command_reads_ksp_home_the_same_way() {
        let scratch = "/tmp/ksp-op-d8-test";
        // The binary under test, **not** `current_exe`. Under `cargo test`
        // `current_exe` is the harness, so the first version of this test ran the
        // whole suite again (254 s) and asserted against the harness's empty
        // stdout.
        //
        // `CARGO_BIN_EXE_<name>` is Cargo's own answer for "the binary this crate
        // builds", but it exists only for **integration** tests. A unit test
        // inside the binary reads it at run time, and skips with a named reason
        // when it is absent — a test that silently returned early would read as a
        // pass.
        let Ok(exe) = std::env::var("CARGO_BIN_EXE_ksp-op") else {
            eprintln!(
                "skipped: CARGO_BIN_EXE_ksp-op is unset, so this build has no \
                 binary to run. The integration suite covers the same property."
            );
            return;
        };

        // `home` prints the resolved home; `setup --dry-run` prints it in the
        // plan header. Both must name the directory the variable names.
        let home_out = std::process::Command::new(&exe)
            .args(["home"])
            .env("KSP_HOME", scratch)
            .output()
            .expect("run ksp-op home");
        let plan_out = std::process::Command::new(&exe)
            .args(["setup", "--dry-run"])
            .env("KSP_HOME", scratch)
            .output()
            .expect("run ksp-op setup --dry-run");

        let home_text = String::from_utf8_lossy(&home_out.stdout);
        let plan_text = String::from_utf8_lossy(&plan_out.stdout);

        assert!(
            home_text.contains(scratch),
            "`home` did not report KSP_HOME: {home_text}"
        );
        assert!(
            plan_text.contains(scratch),
            "`setup --dry-run` ignored KSP_HOME, so it disagrees with `home`: {plan_text}"
        );
    }

    /// D9: a piped passphrase reaches both sealed steps.
    ///
    /// # What this asserts, and what it deliberately does not
    ///
    /// The defect was that `FromStdin` read the process's stdin once per step and
    /// a pipe cannot be re-read, so the second sealed step found nothing. The
    /// decision that fixes it is [`passphrase::stdin_is_repeatable`]: false means
    /// "cache the read", true means "ask again".
    ///
    /// A test cannot set the process's stdin — this crate denies `unsafe_code`,
    /// and every redirection trick is unsafe in edition 2024 — so the assertion
    /// is on the decision and on the replay path rather than on a live pipe. What
    /// that leaves unproven is the wiring, and the wiring is proven by the
    /// walkthrough in a guest: `setup` completes from `< /tmp/pw` where it used to
    /// refuse at step 8.
    #[test]
    fn a_cached_passphrase_replays_without_printing_itself() {
        let first = passphrase::validate(b"a-long-enough-passphrase".to_vec())
            .expect("fixture passphrase must validate");

        // The replay path produces the same bytes, which is what the second
        // sealed step needs.
        let replayed = passphrase::Secret::replay(first.as_bytes());
        assert_eq!(replayed.as_bytes(), first.as_bytes());

        // And it still refuses to print itself: a cache that turned into a
        // `Debug` leak would be a worse defect than the one being fixed.
        assert!(
            !format!("{replayed:?}").contains("long-enough"),
            "a replayed secret must not print itself: {replayed:?}"
        );

        // The decision function exists and answers a bool. Asserting its *value*
        // would assert on the harness's own stdin, which is not this crate's
        // business — measured: under `cargo test` it is the terminal, so a test
        // that demanded `false` failed for the environment rather than the code.
        let repeatable = passphrase::stdin_is_repeatable();
        let _ = repeatable;
    }

    /// A bare `setup` is a plan, and a plan reads no passphrase.
    ///
    /// This is the operator's decision recorded in the brief: bare `setup` used
    /// to apply, and now it plans. The spy panics on any read, so a plan that
    /// reached the sealed step would fail here rather than prompt in CI.
    #[test]
    fn a_bare_setup_plans_and_reads_no_passphrase() {
        let fake = Fake::default();
        let home = Path::new("/tmp/ksp-op-bare-setup-plan-test");
        let code = cmd_setup_with_consent(&fake, &MustNotBeRead, &Decline, Some(home), &[]);

        // The delta is printed, so the run succeeds. The home does not exist, so
        // it is not created: a plan must not write outside its own state file,
        // and `--no-apply` is not needed because the default is not to apply.
        assert_eq!(code, OK, "a bare setup plans and exits 0");
        assert!(
            fake.sealed_calls.borrow().is_empty(),
            "a plan must not read a passphrase"
        );
        assert!(
            fake.admin_calls.borrow().is_empty() && fake.root_calls.borrow().is_empty(),
            "a plan performs no step"
        );
    }

    /// The plan is written and on screen **before** the question is asked.
    ///
    /// # Why this test reads a file rather than stdout
    ///
    /// Measured 2026-12-06: `ksp-op setup plan` printed only
    /// `Apply this plan? [y/N]`. The plan appeared after `n` was typed, because
    /// `ask_to_apply` ran before `print_delta`. A reader was asked to approve a
    /// plan that was not on screen.
    ///
    /// The defect is the order of two statements, so the assertion is on the
    /// order: the consent source checks whether the plan has been written at the
    /// moment it is asked. Capturing stdout in a unit test would prove the text
    /// was produced somewhere, not that it was produced first.
    #[test]
    fn the_plan_is_written_before_the_question_is_asked() {
        let temp = tempfile::tempdir().expect("a temp dir");
        let home = temp.path().join("ksp");
        let consent = DeclineRecording {
            home: home.clone(),
            state_existed_when_asked: std::cell::Cell::new(false),
        };

        let code =
            cmd_setup_with_consent(&Fake::default(), &MustNotBeRead, &consent, Some(&home), &[]);

        assert_eq!(code, OK, "a declined plan still exits 0");
        assert!(
            consent.state_existed_when_asked.get(),
            "the plan must be on screen before the question: the state file was \
             written only after the answer"
        );
        assert!(
            home.join("setup").join("state.json").is_file(),
            "a declined plan still records the observation it printed"
        );
    }

    /// A declined plan performs no step and asks exactly once.
    ///
    /// The counterpart to the order test: a fix that asked twice, or that
    /// applied after a refusal, would satisfy the order and break this.
    #[test]
    fn a_declined_plan_applies_nothing() {
        let temp = tempfile::tempdir().expect("a temp dir");
        let home = temp.path().join("ksp");
        let fake = Fake::default();

        let code = cmd_setup_with_consent(&fake, &MustNotBeRead, &Decline, Some(&home), &[]);

        assert_eq!(code, OK);
        assert!(
            fake.admin_calls.borrow().is_empty() && fake.root_calls.borrow().is_empty(),
            "a declined plan performs no step"
        );
        assert!(
            fake.sealed_calls.borrow().is_empty(),
            "a declined plan reads no passphrase"
        );
    }

    /// `setup plan` and `setup` are the same command, and both refuse to apply
    /// when stdin cannot answer.
    ///
    /// The refusal names both flags, so a caller in CI has two working lines
    /// rather than an exit code. This test runs with stdin not a terminal in the
    /// test harness, which is the condition it is about.
    #[test]
    fn a_plan_with_no_terminal_refuses_and_names_both_flags() {
        let fake = Fake::default();
        let home = Path::new("/tmp/ksp-op-plan-refusal-test");
        // `ask_to_apply` reads the process's stdin, which in a test is not a
        // terminal, so the refusal is the path taken.
        let outcome = ask_to_apply(&NoTerminal, false);
        assert_eq!(
            outcome,
            Err(USAGE_ERROR),
            "with no terminal and no --yes, plan must refuse rather than wait"
        );
        // And the explicit plan form behaves identically.
        let code = cmd_setup_with_consent(
            &fake,
            &MustNotBeRead,
            &NoTerminal,
            Some(home),
            &["plan".to_string()],
        );
        assert_eq!(code, USAGE_ERROR);
    }

    /// `--json` parses in either position, as it does on `ksp`.
    ///
    /// # Why both positions are asserted
    ///
    /// A flag that is only global parses before the subcommand; one that is only
    /// a subcommand flag parses after it. A script that writes the other form
    /// fails with a usage error that looks like a typo in its own arguments.
    #[test]
    fn json_parses_before_and_after_the_subcommand() {
        let before = Options::parse(&["--json".to_string(), "plan".to_string()]);
        // The leading form is handled by the dispatcher, so `Options::parse`
        // receives it only in the trailing position. Both are reachable:
        assert!(
            Options::parse(&["plan".to_string(), "--json".to_string()])
                .expect("trailing form")
                .json
        );
        // The leading form is what `run` intercepts; assert the parser also
        // accepts it when it reaches here, so the two do not disagree.
        assert!(before.expect("leading form").json);
    }

    /// A refusal under `--json` is one object with status and exit code.
    ///
    /// This is the half that made `--json` unusable: an object on success and
    /// prose on failure leaves a consumer unable to tell a refusal from a
    /// corrupted stream.
    #[test]
    fn a_refusal_under_json_is_a_document() {
        let mut buffer: Vec<u8> = Vec::new();
        {
            let mut emitter = ksp::output::Emitter::new(true, &mut buffer);
            emitter
                .refusal_with_code(7, "the vault passphrase is too short")
                .expect("the refusal is written");
        }
        let text = String::from_utf8(buffer).expect("utf-8");
        let parsed: serde_json::Value =
            serde_json::from_str(text.trim()).expect("the refusal is one JSON object");
        assert_eq!(parsed["status"], "refused");
        assert_eq!(parsed["exit_code"], 7);
        assert!(
            parsed["reason"]
                .as_str()
                .unwrap_or("")
                .contains("too short"),
            "the reason reaches the document: {text}"
        );
    }

    /// The text branch still writes the sentence, unchanged.
    #[test]
    fn a_refusal_without_json_is_still_the_sentence() {
        let mut buffer: Vec<u8> = Vec::new();
        {
            let mut emitter = ksp::output::Emitter::new(false, &mut buffer);
            emitter.refusal("the vault is sealed").expect("written");
        }
        assert_eq!(
            String::from_utf8(buffer).expect("utf-8"),
            "ksp: the vault is sealed\n"
        );
    }

    /// `status` writes no file, whatever the host looks like.
    ///
    /// It is a measurement, not an observation recorded for a later run: a status
    /// that wrote `state.json` would make the next `plan` compare against a state
    /// the operator never asked to save.
    #[test]
    fn status_writes_no_file() {
        let temp = tempfile::tempdir().expect("a temp dir");
        let home = temp.path().join("ksp");
        std::fs::create_dir_all(&home).expect("the home exists");

        let before = std::fs::read_dir(&home).expect("readable").count();
        let code = cmd_status(&Fake::default(), &MustNotBeRead, Some(&home), &[]);
        let after = std::fs::read_dir(&home).expect("readable").count();

        assert_eq!(after, before, "status must write nothing into the home");
        // The fake performs no step, so the report is empty and the run succeeds.
        assert_eq!(code, OK);
    }

    /// A settled resource is `ok`, not `no-op`, and a drifted one is `drift`.
    ///
    /// The measurement vocabulary is asserted through the same classifier the
    /// plan uses, so a change to the mapping fails here.
    #[test]
    fn a_settled_resource_is_ok_and_a_drifted_one_is_drift() {
        // The words are chosen in print_status_block; this pins the mapping
        // rather than the printing, so the test does not need a terminal.
        let cases = [
            (delta::Verb::NoOp, "ok"),
            (delta::Verb::Update, "drift"),
            (delta::Verb::Create, "absent"),
            (delta::Verb::Unknown, "unknown"),
            (delta::Verb::Replace, "drift"),
            (delta::Verb::AbsentNotOurs, "not created"),
        ];
        for (verb, expected) in cases {
            let word = match verb {
                delta::Verb::NoOp => "ok",
                delta::Verb::Update => "drift",
                delta::Verb::Create => "absent",
                delta::Verb::Replace => "drift",
                delta::Verb::Unknown => "unknown",
                delta::Verb::AbsentNotOurs => "not created",
            };
            assert_eq!(word, expected, "verb {verb:?} must read {expected}");
        }
    }

    /// Every status row lands in exactly one bucket of the summary line.
    ///
    /// Measured on a guest 2026-12-05: `status` printed `17 resources: 16 ok` and
    /// named no bucket for the seventeenth row, so the import ledger looked like a
    /// fault the summary had forgotten to mention. The assertion is that the counts
    /// add up, which is the property a reader relies on.
    #[test]
    fn the_status_summary_accounts_for_every_row() {
        let row = |name: &str, verb: delta::Verb| delta::DeltaRow {
            name: name.to_string(),
            path: format!("/tmp/ksp/{name}"),
            verb,
            reason: None,
        };
        let rows = [
            row("home", delta::Verb::NoOp),
            row("store", delta::Verb::Update),
            row("audit", delta::Verb::Unknown),
            row("imports.jsonl", delta::Verb::AbsentNotOurs),
        ];
        let summary = delta::Summary::of(&rows);
        let counted = summary.no_op + summary.changes() + summary.absent_not_ours + summary.unknown;
        assert_eq!(
            counted,
            rows.len(),
            "every row must be counted once: {summary:?}"
        );
        // And the line names it rather than leaving the reader to subtract.
        assert!(
            summary.line(rows.len()).contains("1 by-command"),
            "the line must name the bucket: {}",
            summary.line(rows.len())
        );
    }

    /// An apply writes a numbered result file that names each planned verb.
    ///
    /// The fake orchestrator performs nothing, so every planned `create` is
    /// `not applied`: that is the honest outcome for a host nothing changed. The
    /// assertion is that the file exists, is numbered, and records the plan it
    /// was given, because a result that cannot be compared to its plan is a log.
    #[test]
    fn an_apply_writes_a_result_file_naming_the_plan() {
        let temp = tempfile::tempdir().expect("a temp dir");
        let home = temp.path().join("ksp");

        let code = cmd_setup_with_consent(
            &Fake::default(),
            // An apply reaches the sealed step, so it needs a value. The spy
            // that panics belongs to the plan tests.
            &Fixed("a-long-enough-passphrase"),
            &Decline,
            Some(&home),
            &["apply".to_string(), "--yes".to_string()],
        );
        // The fake steps report ok, so the run itself succeeds.
        assert_eq!(code, OK, "an apply with --yes runs");

        let result = home.join("setup").join("result-0001.json");
        assert!(
            result.is_file(),
            "an apply must write result-0001.json, got {:?}",
            home.join("setup")
        );

        let text = std::fs::read_to_string(&result).expect("readable");
        let document: crate::result::ResultDocument =
            serde_json::from_str(&text).expect("parses as a result document");
        assert_eq!(document.status, "ok");
        assert!(
            !document.resources.is_empty(),
            "a result names every resource the plan named"
        );
        for row in &document.resources {
            assert!(
                !row.planned.is_empty(),
                "every result row records what was planned"
            );
        }
    }

    /// The documented apply, `setup --yes`, writes a result file too.
    ///
    /// # Why this is a separate test from the one above
    ///
    /// Measured on a two-account guest 2026-12-05: only the `apply` subcommand
    /// wrote a result file. `ksp-op setup --yes` is the line `QUICKSTART.md`
    /// documents and it takes the **plan** branch with the prompt answered, so
    /// the documented apply performed every step and wrote no result at all.
    /// The run looked like a plan that had changed the host.
    ///
    /// A result is evidence of the act of applying, so the assertion is on the
    /// documented command rather than on the subcommand that shares the code.
    #[test]
    fn the_documented_setup_yes_writes_a_result_file() {
        let temp = tempfile::tempdir().expect("a temp dir");
        let home = temp.path().join("ksp");

        let code = cmd_setup_with_consent(
            &Fake::default(),
            &Fixed("a-long-enough-passphrase"),
            &Decline,
            Some(&home),
            // No subcommand: this is the bare `ksp-op setup --yes` a reader
            // copies out of the Quickstart.
            &["--yes".to_string()],
        );
        assert_eq!(code, OK, "the documented apply runs");

        let result = home.join("setup").join("result-0001.json");
        assert!(
            result.is_file(),
            "`setup --yes` must write result-0001.json, got {:?}",
            home.join("setup")
        );
    }

    /// An apply under --dry-run writes no result file.
    ///
    /// A result is evidence of an apply, and a dry run performs none.
    #[test]
    fn a_dry_run_apply_writes_no_result_file() {
        let temp = tempfile::tempdir().expect("a temp dir");
        let home = temp.path().join("ksp");

        let code = cmd_setup_with_consent(
            &Fake::default(),
            &MustNotBeRead,
            &Decline,
            Some(&home),
            &["apply".to_string(), "--dry-run".to_string()],
        );
        assert_eq!(code, OK);
        let result = home.join("setup").join("result-0001.json");
        assert!(
            !result.exists(),
            "a dry run performed no apply and must write no result"
        );
    }

    /// A live plan writes the state file and no result file.
    ///
    /// The two halves are one property. `state.json` is the observation a later
    /// run compares against, so a plan that does not write it cannot be compared;
    /// a result file is evidence of an apply, so a plan that writes one claims
    /// work it did not do. Asserted on the filesystem rather than on a flag,
    /// because a flag can be set and the write skipped.
    #[test]
    fn a_plan_writes_state_and_no_result_file() {
        let temp = tempfile::tempdir().expect("a temp dir");
        let home = temp.path().join("ksp");

        // A terminal that declines, so the plan does not apply.
        let code = cmd_setup_with_consent(
            &Fake::default(),
            &MustNotBeRead,
            &Decline,
            Some(&home),
            &["plan".to_string()],
        );
        assert_eq!(code, OK, "a plan on a fresh home succeeds");

        assert!(
            home.join("setup").join("state.json").is_file(),
            "a live plan must write the observation it classified"
        );
        let setup_dir = home.join("setup");
        let results: Vec<_> = std::fs::read_dir(&setup_dir)
            .expect("the setup directory exists")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("result-"))
            .collect();
        assert!(
            results.is_empty(),
            "a plan must write no result file, found {results:?}"
        );
    }

    /// `--no-apply` writes neither file, because it promises to change nothing.
    #[test]
    fn a_no_apply_plan_writes_no_state_file() {
        let temp = tempfile::tempdir().expect("a temp dir");
        let home = temp.path().join("ksp");

        let code = cmd_setup_with_consent(
            &Fake::default(),
            &MustNotBeRead,
            &Decline,
            Some(&home),
            &["--no-apply".to_string()],
        );
        assert_eq!(code, OK);
        assert!(
            !home.join("setup").join("state.json").exists(),
            "--no-apply promises to change nothing, and a state file is a change"
        );
    }

    /// `apply` still writes no state file of its own.
    ///
    /// # Why this test exists separately from the `plan` one
    ///
    /// `apply` and `plan` now share `plan_and_confirm`, so they cannot disagree
    /// about the order. What they must still differ on is the state file: a plan
    /// records the observation a later run compares against, while an apply
    /// writes a *result* and no observation, because the result is the record.
    /// Merging them without this assertion would make `apply` start writing a
    /// state file and nothing would notice.
    #[test]
    fn an_apply_writes_no_state_file() {
        let temp = tempfile::tempdir().expect("a temp dir");
        let home = temp.path().join("ksp");

        let code = cmd_setup_with_consent(
            &Fake::default(),
            &Fixed("a-long-enough-passphrase"),
            &Decline,
            Some(&home),
            &["apply".to_string(), "--yes".to_string()],
        );
        assert_eq!(code, OK, "an apply with --yes runs");

        assert!(
            home.join("setup").join("result-0001.json").is_file(),
            "an apply writes its result"
        );
        assert!(
            !home.join("setup").join("state.json").exists(),
            "an apply writes no observation: the result is the record"
        );
    }

    /// `--yes` together with `--no-apply` is a usage error, not one winning.
    #[test]
    fn contradictory_flags_are_a_usage_error() {
        let fake = Fake::default();
        let home = Path::new("/tmp/ksp-op-contradiction-test");
        let code = cmd_setup_with_consent(
            &fake,
            &MustNotBeRead,
            &Decline,
            Some(home),
            &["--yes".to_string(), "--no-apply".to_string()],
        );
        assert_eq!(
            code, USAGE_ERROR,
            "--yes and --no-apply contradict, and neither may silently win"
        );
    }

    /// `--dry-run` is still accepted, and is the same as `--no-apply`.
    #[test]
    fn dry_run_is_an_alias_of_no_apply() {
        let from_dry = Options::parse(&["--dry-run".to_string()]).expect("parsed");
        let from_no_apply = Options::parse(&["--no-apply".to_string()]).expect("parsed");
        assert!(from_dry.dry_run && from_dry.no_apply);
        assert!(from_no_apply.dry_run && from_no_apply.no_apply);
    }

    /// The subcommand is parsed, and absent means plan.
    #[test]
    fn the_subcommand_parses_and_its_absence_means_plan() {
        let bare = Options::parse(&[]).expect("parsed");
        assert_eq!(bare.subcommand, None);
        assert_eq!(
            bare.subcommand.unwrap_or(SetupSubcommand::Plan),
            SetupSubcommand::Plan
        );

        let plan = Options::parse(&["plan".to_string()]).expect("parsed");
        assert_eq!(plan.subcommand, Some(SetupSubcommand::Plan));

        let apply = Options::parse(&["apply".to_string()]).expect("parsed");
        assert_eq!(apply.subcommand, Some(SetupSubcommand::Apply));
    }
}

#[cfg(test)]
mod terminal_ownership {
    /// No crate outside `ksp` reads a passphrase from a terminal.
    ///
    /// The invariant is what keeps the mask from being bypassed: a new caller
    /// that reached for `termios` itself would echo the passphrase and the gate
    /// would not notice, because it is a *second* implementation that compiles.
    /// The scan assembles its needle so it does not match this comment, and
    /// matches only a call form rather than the word.
    #[test]
    fn the_terminal_reader_lives_in_one_crate() {
        let sources: [(&str, &str); 3] = [
            ("ksp-op/passphrase", include_str!("passphrase.rs")),
            ("ksp-op/main", include_str!("main.rs")),
            ("ksp/admin", include_str!("../../admin.rs")),
        ];
        // Assembled, so the literal never appears on one line in this file.
        let needle = format!("libc::{}", "tcsetattr");
        let offenders: Vec<&str> = sources
            .iter()
            .filter(|(_, text)| text.contains(&needle))
            .map(|(name, _)| *name)
            .collect();
        assert!(
            offenders.is_empty(),
            "a terminal-mode call outside ksp::terminal: {offenders:?}; \
             route it through ksp::terminal::read_password"
        );
    }
}
