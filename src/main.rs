use clap::{Parser, Subcommand};
use futag::builder::{Builder, BuilderConfig, ConsumerBuilder, ConsumerBuilderConfig};
use futag::fuzzer::{Fuzzer, FuzzerConfig};
use futag::generator::{
    CallstackTarget, CompileOptions, ContextGenerationOptions, GenerationOptions, Generator,
    GeneratorConfig, NatchGenerator,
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
    #[command(about = "Run compiled fuzz targets and process crashes")]
    Fuzz {
        #[arg(long, value_name = "PATH")]
        fuzz_driver_path: PathBuf,
        #[arg(long, value_name = "PATH", conflicts_with = "clang")]
        futag_llvm: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        clang: Option<PathBuf>,
        #[arg(long, default_value_t = 1)]
        fork: usize,
        #[arg(long, default_value_t = 300)]
        totaltime: u64,
        #[arg(long, default_value_t = 10)]
        timeout: u64,
        #[arg(long, default_value_t = 2048)]
        memlimit: u64,
        #[arg(long)]
        coverage: bool,
        #[arg(long)]
        leak: bool,
        #[arg(long)]
        gdb: bool,
        #[arg(long, value_name = "PATH")]
        source_path: Option<PathBuf>,
        #[arg(long)]
        natch: bool,
        #[arg(long, default_value = "")]
        extra_param: String,
    },
    #[command(about = "Build and analyze a library automatically")]
    Build {
        #[arg(long, value_name = "PATH")]
        library_root: PathBuf,
        #[arg(long, value_name = "PATH", conflicts_with = "clang")]
        futag_llvm: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        clang: Option<PathBuf>,
        #[arg(long, default_value = "")]
        flags: String,
        #[arg(long)]
        clean: bool,
        #[arg(long)]
        no_intercept: bool,
        #[arg(long, default_value = ".futag-build")]
        build_path: String,
        #[arg(long, default_value = ".futag-install")]
        install_path: String,
        #[arg(long, default_value = ".futag-analysis")]
        analysis_path: String,
        #[arg(long, default_value_t = 4)]
        processes: usize,
        #[arg(long, default_value = "")]
        build_ex_params: String,
    },
    #[command(about = "Merge Futag analyzer JSON files")]
    Analyze {
        #[arg(long, value_name = "PATH")]
        library_root: PathBuf,
        #[arg(long, default_value = ".futag-build")]
        build_path: String,
        #[arg(long, default_value = ".futag-install")]
        install_path: String,
        #[arg(long, default_value = ".futag-analysis")]
        analysis_path: String,
    },
    #[command(about = "Build a consumer and collect library call contexts")]
    ConsumerBuild {
        #[arg(long, value_name = "PATH")]
        library_root: PathBuf,
        #[arg(long, value_name = "PATH")]
        consumer_root: PathBuf,
        #[arg(long, value_name = "PATH", conflicts_with = "clang")]
        futag_llvm: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        clang: Option<PathBuf>,
        #[arg(long, default_value = "")]
        flags: String,
        #[arg(long)]
        clean: bool,
        #[arg(long, default_value = ".futag-build")]
        build_path: String,
        #[arg(long, default_value = ".futag-consumer")]
        consumer_report_path: String,
        #[arg(long, default_value = ".futag-analysis/futag-4consumer.json")]
        db_filepath: String,
        #[arg(long, default_value_t = 4)]
        processes: usize,
        #[arg(long, default_value = "")]
        build_ex_params: String,
    },
    #[command(about = "Merge consumer analyzer JSON files")]
    ConsumerAnalyze {
        #[arg(long, value_name = "PATH")]
        library_root: PathBuf,
        #[arg(long, value_name = "PATH")]
        consumer_root: PathBuf,
        #[arg(long, default_value = ".futag-build")]
        build_path: String,
        #[arg(long, default_value = ".futag-consumer")]
        consumer_report_path: String,
        #[arg(long, default_value = ".futag-analysis/futag-4consumer.json")]
        db_filepath: String,
    },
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
    #[command(about = "Generate fuzz targets and seed corpus from Natch JSON")]
    Natch {
        #[arg(long, value_name = "PATH")]
        library_root: PathBuf,
        #[arg(long, value_name = "PATH")]
        natch_json: PathBuf,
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
        #[arg(long, default_value_t = 10)]
        max_wrappers: usize,
        #[arg(long)]
        no_clean: bool,
    },
    #[command(about = "Generate and optionally compile a target from Natch callstack JSON")]
    Callstack {
        #[arg(long, value_name = "PATH")]
        library_root: PathBuf,
        #[arg(long, value_name = "PATH")]
        callstack: PathBuf,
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
        build: bool,
        #[arg(long)]
        compile: bool,
        #[arg(long, default_value_t = 4)]
        workers: usize,
        #[arg(long)]
        keep_failed: bool,
        #[arg(long)]
        anonymous: bool,
        #[arg(long, default_value_t = 10)]
        max_wrappers: usize,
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
        Command::Fuzz {
            fuzz_driver_path,
            futag_llvm,
            clang,
            fork,
            totaltime,
            timeout,
            memlimit,
            coverage,
            leak,
            gdb,
            source_path,
            natch,
            extra_param,
        } => {
            let toolchain = resolve_toolchain(futag_llvm, clang)?;
            let mut config = FuzzerConfig::new(fuzz_driver_path, toolchain);
            config.fork = fork;
            config.totaltime = totaltime;
            config.timeout = timeout;
            config.memlimit = memlimit;
            config.coverage = coverage;
            config.leak = leak;
            config.gdb = gdb;
            config.source_path = source_path.unwrap_or_default();
            config.natch = natch;
            let mut fuzzer = Fuzzer::new(config)?;
            let report = fuzzer.fuzz(&extra_param)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Build {
            library_root,
            futag_llvm,
            clang,
            flags,
            clean,
            no_intercept,
            build_path,
            install_path,
            analysis_path,
            processes,
            build_ex_params,
        } => {
            let toolchain = resolve_toolchain(futag_llvm, clang)?;
            let mut config = BuilderConfig::new(library_root, toolchain);
            config.flags = flags;
            config.clean = clean;
            config.intercept = !no_intercept;
            config.build_path = build_path;
            config.install_path = install_path;
            config.analysis_path = analysis_path;
            config.processes = processes;
            config.build_ex_params = build_ex_params;
            let mut builder = Builder::new(config)?;
            let ok = builder.auto_build()?;
            let analysis = if ok { Some(builder.analyze()?) } else { None };
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": ok,
                    "steps": builder.build_status,
                    "analysis": analysis,
                }))?
            );
            if !ok {
                return Err(futag::Error::Build("Library build failed".to_owned()));
            }
        }
        Command::Analyze {
            library_root,
            build_path,
            install_path,
            analysis_path,
        } => {
            let mut config =
                BuilderConfig::new(library_root, ToolchainConfig::for_generation_only());
            config.build_path = build_path;
            config.install_path = install_path;
            config.analysis_path = analysis_path;
            let builder = Builder::new(config)?;
            println!("{}", serde_json::to_string_pretty(&builder.analyze()?)?);
        }
        Command::ConsumerBuild {
            library_root,
            consumer_root,
            futag_llvm,
            clang,
            flags,
            clean,
            build_path,
            consumer_report_path,
            db_filepath,
            processes,
            build_ex_params,
        } => {
            let toolchain = resolve_toolchain(futag_llvm, clang)?;
            let mut config = ConsumerBuilderConfig::new(library_root, consumer_root, toolchain);
            config.flags = flags;
            config.clean = clean;
            config.build_path = build_path;
            config.consumer_report_path = consumer_report_path;
            config.db_filepath = db_filepath;
            config.processes = processes;
            config.build_ex_params = build_ex_params;
            let mut builder = ConsumerBuilder::new(config)?;
            let ok = builder.auto_build()?;
            let contexts = if ok { Some(builder.analyze()?) } else { None };
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": ok,
                    "steps": builder.build_status,
                    "contexts": contexts,
                }))?
            );
            if !ok {
                return Err(futag::Error::Build("Consumer build failed".to_owned()));
            }
        }
        Command::ConsumerAnalyze {
            library_root,
            consumer_root,
            build_path,
            consumer_report_path,
            db_filepath,
        } => {
            let mut config = ConsumerBuilderConfig::new(
                library_root,
                consumer_root,
                ToolchainConfig::for_generation_only(),
            );
            config.build_path = build_path;
            config.consumer_report_path = consumer_report_path;
            config.db_filepath = db_filepath;
            let builder = ConsumerBuilder::new(config)?;
            println!("{}", serde_json::to_string_pretty(&builder.analyze()?)?);
        }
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
        Command::Natch {
            library_root,
            natch_json,
            analysis,
            output,
            build_path,
            install_path,
            target_type,
            anonymous,
            max_wrappers,
            no_clean,
        } => {
            let mut config = GeneratorConfig::new(library_root);
            config.json_file = analysis;
            config.output_path = output;
            config.build_path = build_path;
            config.install_path = install_path;
            config.target_type = target_type.parse()?;
            config.clean_output = !no_clean;
            let mut generator = NatchGenerator::new(config, natch_json)?;
            let report = generator.gen_targets(anonymous, max_wrappers)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Callstack {
            library_root,
            callstack,
            analysis,
            output,
            build_path,
            install_path,
            target_type,
            futag_llvm,
            clang,
            build,
            compile,
            workers,
            keep_failed,
            anonymous,
            max_wrappers,
            no_clean,
        } => {
            let target = CallstackTarget::load(callstack)?;
            let toolchain = resolve_toolchain(futag_llvm, clang)?;
            if build {
                let mut config = BuilderConfig::new(&library_root, toolchain.clone());
                config.build_path = build_path.clone();
                config.install_path = install_path.clone();
                let mut builder = Builder::new(config)?;
                if !builder.auto_build()? {
                    return Err(futag::Error::Build("Library build failed".to_owned()));
                }
                builder.analyze()?;
            }
            let mut config = GeneratorConfig::new(library_root);
            config.json_file = analysis;
            config.output_path = output;
            config.build_path = build_path;
            config.install_path = install_path;
            config.target_type = target_type.parse()?;
            config.toolchain = toolchain;
            config.clean_output = !no_clean;
            let mut generator = Generator::new(config)?;
            generator.configure_callstack(anonymous, max_wrappers);
            let generated = generator.gen_targets_from_callstack(&target.qname)?
                || generator.has_generated_targets();
            if !generated {
                return Err(futag::Error::Generation(format!(
                    "Could not generate target for {}",
                    target.qname
                )));
            }
            let compiled = if compile {
                Some(generator.compile_targets(CompileOptions {
                    workers,
                    keep_failed,
                    ..CompileOptions::default()
                })?)
            } else {
                None
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "target": target,
                    "generated": generated,
                    "compile": compiled,
                }))?
            );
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

fn resolve_toolchain(
    futag_llvm: Option<PathBuf>,
    clang: Option<PathBuf>,
) -> futag::Result<ToolchainConfig> {
    match futag_llvm {
        Some(path) => ToolchainConfig::from_futag_llvm(path),
        None => Ok(ToolchainConfig::from_system(clang.as_deref())),
    }
}
