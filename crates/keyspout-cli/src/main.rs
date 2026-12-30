//! `ksp`: Keyspout's command line.
//!
//! One binary with the user commands, internal sharing aliases and the local
//! Personal UI. Every command is a thin shell around `keyspout-core` and
//! `keyspout-store`; the checks live in those crates so both surfaces agree.

mod agent_key;
mod cli;
mod config;
mod import;
mod install;
mod names;
mod ops;
mod password_channel;
mod password_input;
mod platform;
mod protected;
mod protected_cmd;
mod reset;
mod scheduler;
mod setup;
mod share;
mod share_approval;
mod share_exchange;
mod share_request;
mod team;
mod ui;

use clap::Parser;

fn main() {
    password_channel::init();
    let argv = cli::normalize_args(std::env::args().collect());
    let args = cli::Cli::try_parse_from(&argv).unwrap_or_else(|error| {
        // Keep valid zero-argument commands and the parser's normal error codes.
        if error.kind() == clap::error::ErrorKind::MissingRequiredArgument {
            use clap::CommandFactory;
            let mut command = cli::Cli::command();
            command.build();
            let mut current = &mut command;
            for word in argv.iter().skip(1).filter(|word| *word != "--json") {
                if current.find_subcommand(word).is_none() {
                    error.exit();
                }
                current = current.find_subcommand_mut(word).expect("matched command");
            }
            eprintln!("{}", current.render_long_help());
            std::process::exit(2);
        }
        error.exit()
    });
    let code = match cli::run(args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("ksp: {e}");
            1
        }
    };
    std::process::exit(code);
}
