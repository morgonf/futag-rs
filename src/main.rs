use clap::{Parser, Subcommand};
use futag::generator::{
    CompileOptions, ContextGenerationOptions, GenerationOptions, Generator, GeneratorConfig,
};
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
    #[command(about = "Generate memcpy-based fuzz targets from analysis JSON")]
    Generate {
        #[arg(long, value_name = "PATH")]
        library_root: PathBuf,
        #[arg(long, default_value = "memcpy", value_parser = ["memcpy", "fdp", "blob"])]
        backend: String,
        #[arg(long, value_name = "PATH")]
        analysis: Option<PathBuf>,
        #[arg(long, default_value = "futag-fuzz-drivers")]
        output: String,
        #[arg(long, default_value = ".futag-build")]
        build_path: String,
        #[arg(long, default_value = ".futag-install")]
        install_path: String,
        #[arg(long, default_value = "libfuzzer", value_parser = ["libfuzzer", "aflplusplus"])]
        target_type: String,
        #[arg(long)]
        anonymous: bool,
        #[arg(long, value_name = "PATH")]
        from_list: Option<PathBuf>,
        #[arg(long, default_value_t = 10)]
        max_wrappers: usize,
        #[arg(long, default_value_t = 10000)]
        max_functions: usize,
        #[arg(long)]
        internal_contexts: bool,
        #[arg(long = "exclude-header")]
        exclude_headers: Vec<String>,
        #[arg(long)]
        no_clean: bool,
    },
    #[command(about = "Generate fuzz targets from consumer call contexts")]
    Context {
        #[arg(long, value_name = "PATH")]
        library_root: PathBuf,
        #[arg(long, value_name = "PATH")]
        analysis: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        contexts: Option<PathBuf>,
        #[arg(long, default_value = "futag-context-fuzz-drivers")]
        output: String,
        #[arg(long, default_value = ".futag-build")]
        build_path: String,
        #[arg(long, default_value = ".futag-install")]
        install_path: String,
        #[arg(long, default_value = "libfuzzer", value_parser = ["libfuzzer", "aflplusplus"])]
        target_type: String,
        #[arg(long, default_value_t = 10)]
        max_wrappers: usize,
        #[arg(long = "consumer-include")]
        consumer_include: Vec<String>,
        #[arg(long = "consumer-exclude")]
        consumer_exclude: Vec<String>,
        #[arg(long)]
        no_clean: bool,
    },
    #[command(about = "Compile previously generated fuzz targets")]
    Compile {
        #[arg(long, value_name = "PATH")]
        library_root: PathBuf,
        #[arg(long, value_name = "PATH")]
        analysis: Option<PathBuf>,
        #[arg(long, default_value = "futag-fuzz-drivers")]
        output: String,
        #[arg(long, default_value = ".futag-build")]
        build_path: String,
        #[arg(long, default_value = ".futag-install")]
        install_path: String,
        #[arg(long, default_value = "libfuzzer", value_parser = ["libfuzzer", "aflplusplus"])]
        target_type: String,
        #[arg(long, value_name = "PATH", conflicts_with = "clang")]
        futag_llvm: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        clang: Option<PathBuf>,
        #[arg(long)]
        alter_compiler: Option<String>,
        #[arg(long, default_value_t = 4)]
        workers: usize,
        #[arg(long)]
        keep_failed: bool,
        #[arg(long, default_value = "")]
        extra_params: String,
        #[arg(long, default_value = "")]
        extra_include: String,
        #[arg(long, default_value = "")]
        extra_dynamiclink: String,
        #[arg(long, default_value = "")]
        extra_link: String,
        #[arg(long, default_value = "")]
        flags: String,
        #[arg(long)]
        coverage: bool,
        #[arg(long)]
        drop_original: bool,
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
        Command::Generate {
            library_root,
            backend,
            analysis,
            output,
            build_path,
            install_path,
            target_type,
            anonymous,
            from_list,
            max_wrappers,
            max_functions,
            internal_contexts,
            exclude_headers,
            no_clean,
        } => {
            let mut config = GeneratorConfig::new(library_root);
            config.backend = backend.parse()?;
            config.json_file = analysis;
            config.output_path = output;
            config.build_path = build_path;
            config.install_path = install_path;
            config.target_type = target_type.parse()?;
            config.exclude_headers = exclude_headers;
            config.clean_output = !no_clean;
            let mut generator = Generator::new(config)?;
            let report = generator.gen_targets(GenerationOptions {
                anonymous,
                from_list,
                max_wrappers,
                max_functions,
                internal_contexts,
            })?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Context {
            library_root,
            analysis,
            contexts,
            output,
            build_path,
            install_path,
            target_type,
            max_wrappers,
            consumer_include,
            consumer_exclude,
            no_clean,
        } => {
            let mut config = GeneratorConfig::new(library_root);
            config.json_file = analysis;
            config.output_path = output;
            config.build_path = build_path;
            config.install_path = install_path;
            config.target_type = target_type.parse()?;
            config.clean_output = !no_clean;
            let mut generator = Generator::new(config)?;
            let report = generator.gen_context(ContextGenerationOptions {
                context_json: contexts,
                max_wrappers,
                consumer_include,
                consumer_exclude,
            })?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Compile {
            library_root,
            analysis,
            output,
            build_path,
            install_path,
            target_type,
            futag_llvm,
            clang,
            alter_compiler,
            workers,
            keep_failed,
            extra_params,
            extra_include,
            extra_dynamiclink,
            extra_link,
            flags,
            coverage,
            drop_original,
        } => {
            let toolchain = match futag_llvm {
                Some(path) => ToolchainConfig::from_futag_llvm(path)?,
                None => ToolchainConfig::from_system(clang.as_deref()),
            };
            let mut config = GeneratorConfig::new(library_root);
            config.json_file = analysis;
            config.output_path = output;
            config.build_path = build_path;
            config.install_path = install_path;
            config.target_type = target_type.parse()?;
            config.toolchain = toolchain;
            config.alter_compiler = alter_compiler;
            config.clean_output = false;
            let mut generator = Generator::new(config)?;
            let report = generator.compile_targets(CompileOptions {
                workers,
                keep_failed,
                extra_params,
                extra_include,
                extra_dynamiclink,
                flags,
                coverage,
                keep_original: !drop_original,
                extra_link,
            })?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
    }
    Ok(())
}
