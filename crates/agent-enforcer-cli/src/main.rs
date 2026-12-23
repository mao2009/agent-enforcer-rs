mod cli;
mod commands;
mod mcp;
mod output;
mod state;

use clap::Parser;

use cli::Cli;
use output::CliError;

fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    match commands::dispatch(cli) {
        Ok(code) => std::process::ExitCode::from(code as u8),
        Err(e) => {
            eprintln!("agent-enforcer: [{}] {}", e.code, e.message);
            std::process::ExitCode::from(e.exit as u8)
        }
    }
}

#[allow(dead_code)]
fn _assert_error_type(_: CliError) {}
