use clap::{Parser, Subcommand};
use futag::toolchain::ToolchainConfig;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(name = "futag", version, about = "Automated fuzz target generator")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    #[command(about = "Resolve compiler and analysis tool paths")]
    Toolchain {
        #[arg(long, value_name = "PATH")]
        futag_llvm: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        clang: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> futag::Result<()> {
    match cli.command {
        Command::Toolchain { futag_llvm, clang } => {
            let config = match futag_llvm {
                Some(path) => ToolchainConfig::from_futag_llvm(path)?,
                None => ToolchainConfig::from_system(clang.as_deref()),
            };
            println!("{}", serde_json::to_string_pretty(&config)?);
        }
    }
    Ok(())
}
