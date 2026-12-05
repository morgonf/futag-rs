use super::{CompileCommand, Generator};
use crate::toolchain::TargetType;
use crate::{Error, Result};
use serde::Serialize;
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

const DEBUG_FLAGS: &str = "-g -O0";
const COMPILER_FLAGS: &str = "-fsanitize=address";
const COMPILER_COVERAGE_FLAGS: &str = "-fprofile-instr-generate -fcoverage-mapping ";
const FUZZ_COMPILER_FLAGS: &str = "-fsanitize=address,fuzzer";

#[derive(Debug, Clone)]
pub struct CompileOptions {
    pub workers: usize,
    pub keep_failed: bool,
    pub extra_params: String,
    pub extra_include: String,
    pub extra_dynamiclink: String,
    pub flags: String,
    pub coverage: bool,
    pub keep_original: bool,
    pub extra_link: String,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            workers: 4,
            keep_failed: false,
            extra_params: String::new(),
            extra_include: String::new(),
            extra_dynamiclink: String::new(),
            flags: String::new(),
            coverage: false,
            keep_original: true,
            extra_link: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CompileReport {
    pub generated_targets: usize,
    pub compiled_targets: usize,
    pub failed_targets: usize,
    pub succeeded_path: PathBuf,
    pub failed_path: PathBuf,
}

#[derive(Debug)]
struct CompileJob {
    command: Vec<String>,
    error_path: PathBuf,
    source_path: PathBuf,
    compiler_info: CompileCommand,
}

impl Generator {
    pub fn compile_targets(&mut self, options: CompileOptions) -> Result<CompileReport> {
        if options.workers == 0 {
            return Err(Error::InvalidConfig(
                "Number of compiler workers must be greater than zero".to_owned(),
            ));
        }
        let mut afl_flags = if options.flags.is_empty() {
            if options.coverage {
                format!("{COMPILER_FLAGS} {COMPILER_COVERAGE_FLAGS} {DEBUG_FLAGS} -fPIE")
            } else {
                format!("{COMPILER_FLAGS} {DEBUG_FLAGS} -fPIE ")
            }
        } else if options.coverage {
            format!("{COMPILER_COVERAGE_FLAGS} {}", options.flags)
        } else {
            options.flags.clone()
        };
        let mut libfuzzer_flags = if options.flags.is_empty() {
            if options.coverage {
                format!("{FUZZ_COMPILER_FLAGS} {COMPILER_COVERAGE_FLAGS} {DEBUG_FLAGS}")
            } else {
                format!("{FUZZ_COMPILER_FLAGS} {DEBUG_FLAGS}")
            }
        } else if options.coverage {
            format!("{COMPILER_COVERAGE_FLAGS} {}", options.flags)
        } else {
            options.flags.clone()
        };

        let mut static_libraries = Vec::new();
        collect_by_extension(&self.library_root, "a", &mut static_libraries)?;
        static_libraries.sort();
        let static_linking = if static_libraries.is_empty() {
            Vec::new()
        } else {
            let mut linking = vec!["-Wl,--start-group".to_owned()];
            linking.extend(
                static_libraries
                    .iter()
                    .map(|path| path.to_string_lossy().into_owned()),
            );
            linking.push("-Wl,--end-group".to_owned());
            linking
        };

        let mut jobs = Vec::new();
        let function_directories = direct_directories(&self.tmp_output_path)?;
        for function_directory in function_directories {
            let directory_name = function_directory
                .file_name()
                .unwrap_or_default()
                .to_string_lossy();
            let current = self
                .analysis
                .functions
                .iter()
                .find(|function| function.qname.replace(':', "_") == directory_name)
                .or_else(|| {
                    self.analysis.functions.iter().find(|function| {
                        format!("anonymous_{}", function.name.replace(':', "_")) == directory_name
                    })
                });
            let Some(current) = current else {
                continue;
            };
            let compiler_info = self.compile_command(&current.location.fullpath);
            let preprocessor = Self::preprocessor_flags(&compiler_info.command);
            let mut include_paths = Vec::new();
            let location = Path::new(&compiler_info.location);
            if location.exists() {
                for argument in compiler_info.command.split(' ') {
                    if let Some(include) = argument.strip_prefix("-I") {
                        let include = Path::new(include);
                        let resolved = if include.is_absolute() {
                            include.to_path_buf()
                        } else {
                            location.join(include)
                        };
                        if resolved.exists() {
                            include_paths.push(resolved.to_string_lossy().into_owned());
                        }
                    }
                }
                if !afl_flags.contains("-fPIE") {
                    afl_flags.push_str(" -fPIE");
                }
                if !libfuzzer_flags.contains("-ferror-limit=1") {
                    libfuzzer_flags.push_str(" -ferror-limit=1");
                }
            }

            if let Some(compiled) = self
                .analysis
                .compiled_files
                .iter()
                .find(|file| file.filename == current.location.fullpath)
            {
                include_paths.extend(compiled.include_paths.iter().cloned());
                let options = compiled.compiler_opts.as_vec();
                for pair in options.windows(2) {
                    if pair[0] == "-I" {
                        include_paths.push(pair[1].to_owned());
                    }
                }
            }
            let mut seen = HashSet::new();
            include_paths.retain(|path| seen.insert(path.clone()));
            let mut includes: Vec<String> = include_paths
                .into_iter()
                .map(|path| format!("-I{path}"))
                .collect();
            includes.extend(
                options
                    .extra_include
                    .split(' ')
                    .filter(|path| !path.trim().is_empty())
                    .map(|path| format!("-I{path}")),
            );

            let compiler = match self.target_type {
                TargetType::LibFuzzer => self.toolchain.clangpp.clone(),
                TargetType::AflPlusPlus => self.toolchain.afl_clang_fastpp.clone(),
            };
            let compiler = compiler.map(|path| path.to_string_lossy().into_owned());
            let compiler = self.alter_compiler.clone().or(compiler).ok_or_else(|| {
                Error::InvalidPath("C++ compiler not found in toolchain config".to_owned())
            })?;
            let flags = match self.target_type {
                TargetType::LibFuzzer => &libfuzzer_flags,
                TargetType::AflPlusPlus => &afl_flags,
            };
            let mut linking = if options.extra_dynamiclink.is_empty() {
                static_linking.clone()
            } else {
                options
                    .extra_dynamiclink
                    .split(' ')
                    .map(str::to_owned)
                    .collect()
            };
            linking.extend(
                options
                    .extra_link
                    .split(' ')
                    .filter(|argument| !argument.is_empty())
                    .map(str::to_owned),
            );

            for variant in direct_directories(&function_directory)? {
                for source in files_with_extensions(&variant, &["c", "cc", "cpp"])? {
                    let target_name = source
                        .file_stem()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned();
                    let output = variant.join(format!("{target_name}.out"));
                    let error = variant.join(format!("{target_name}.err"));
                    let mut command = vec![compiler.clone()];
                    command.extend(flags.split(' ').map(str::to_owned));
                    command.extend(preprocessor.iter().cloned());
                    command.extend(includes.iter().cloned());
                    command.extend(options.extra_params.split(' ').map(str::to_owned));
                    command.push(source.to_string_lossy().into_owned());
                    command.push("-o".to_owned());
                    command.push(output.to_string_lossy().into_owned());
                    command.extend(linking.iter().cloned());
                    jobs.push(CompileJob {
                        command,
                        error_path: error,
                        source_path: source,
                        compiler_info: compiler_info.clone(),
                    });
                }
            }
        }

        if !jobs.is_empty() {
            self.toolchain.require_compiler(self.target_type)?;
        }
        run_jobs(&jobs, options.workers, self)?;

        let mut compiled = Vec::new();
        collect_by_extension(&self.tmp_output_path, "out", &mut compiled)?;
        let succeeded_variants: HashSet<PathBuf> = compiled
            .iter()
            .filter_map(|path| path.parent().map(Path::to_path_buf))
            .collect();
        for variant in &succeeded_variants {
            let Some(function_name) = variant.parent().and_then(Path::file_name) else {
                continue;
            };
            let destination = self
                .succeeded_path
                .join(function_name)
                .join(variant.file_name().unwrap_or_default());
            copy_tree(variant, &destination)?;
        }

        let mut sources = Vec::new();
        for extension in ["cc", "c", "cpp"] {
            collect_by_extension(&self.tmp_output_path, extension, &mut sources)?;
        }
        let failed_variants: HashSet<PathBuf> = sources
            .iter()
            .filter_map(|path| path.parent().map(Path::to_path_buf))
            .filter(|path| !succeeded_variants.contains(path))
            .collect();
        if options.keep_failed {
            for variant in failed_variants {
                let Some(function_name) = variant.parent().and_then(Path::file_name) else {
                    continue;
                };
                let destination = self
                    .failed_path
                    .join(function_name)
                    .join(variant.file_name().unwrap_or_default());
                copy_tree(&variant, &destination)?;
            }
        } else if self.failed_path.exists() {
            fs::remove_dir_all(&self.failed_path)?;
        }
        if !options.keep_original && self.tmp_output_path.exists() {
            fs::remove_dir_all(&self.tmp_output_path)?;
        }

        let generated_targets = jobs.len();
        let compiled_targets = compiled.len();
        Ok(CompileReport {
            generated_targets,
            compiled_targets,
            failed_targets: generated_targets.saturating_sub(compiled_targets),
            succeeded_path: self.succeeded_path.clone(),
            failed_path: self.failed_path.clone(),
        })
    }
}

fn run_jobs(jobs: &[CompileJob], workers: usize, generator: &Generator) -> Result<()> {
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..workers.min(jobs.len()) {
            handles.push(scope.spawn(|| -> Result<()> {
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(job) = jobs.get(index) else {
                        return Ok(());
                    };
                    run_job(
                        job,
                        &generator.tmp_output_path,
                        &generator.succeeded_path,
                        &generator.failed_path,
                    )?;
                }
            }));
        }
        for handle in handles {
            handle
                .join()
                .map_err(|_| Error::Build("Compiler worker panicked".to_owned()))??;
        }
        Ok(())
    })
}

fn run_job(job: &CompileJob, temporary: &Path, succeeded: &Path, failed: &Path) -> Result<()> {
    let error_log = fs::File::create(&job.error_path)?;
    let output = Command::new(&job.command[0])
        .args(&job.command[1..])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(error_log))
        .output()?;
    let destination = if output.status.success() {
        succeeded
    } else {
        failed
    };
    let rewritten: Vec<String> = job
        .command
        .iter()
        .map(|argument| {
            argument.replace(
                temporary.to_string_lossy().as_ref(),
                destination.to_string_lossy().as_ref(),
            )
        })
        .collect();
    let mut source = fs::OpenOptions::new().append(true).open(&job.source_path)?;
    write!(
        source,
        "\n// Compile database: \n/*\ncommand: {}\nlocation: {}\nfile: {}\n*/\n\n// Compile command:\n/* \n",
        job.compiler_info.command, job.compiler_info.location, job.compiler_info.file
    )?;
    writeln!(source, "{}", rewritten.join(" "))?;
    source.write_all(b" */\n\n// Error log:\n/* \n")?;
    source.write_all(&fs::read(&job.error_path)?)?;
    source.write_all(b"\n */\n")?;
    Ok(())
}

fn direct_directories(path: &Path) -> Result<Vec<PathBuf>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let mut directories = Vec::new();
    for entry in fs::read_dir(path)? {
        let path = entry?.path();
        if path.is_dir() {
            directories.push(path);
        }
    }
    Ok(directories)
}

fn files_with_extensions(path: &Path, extensions: &[&str]) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(path)? {
        let path = entry?.path();
        if path.is_file()
            && path
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| extensions.contains(&extension))
        {
            files.push(path);
        }
    }
    Ok(files)
}

fn collect_by_extension(root: &Path, extension: &str, output: &mut Vec<PathBuf>) -> Result<()> {
    if !root.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(root)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_by_extension(&path, extension, output)?;
        } else if path.extension().and_then(|value| value.to_str()) == Some(extension) {
            output.push(path);
        }
    }
    Ok(())
}

fn copy_tree(source: &Path, destination: &Path) -> Result<()> {
    fs::create_dir_all(destination)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let source_path = entry.path();
        let destination_path = destination.join(entry.file_name());
        if source_path.is_dir() {
            copy_tree(&source_path, &destination_path)?;
        } else {
            fs::copy(source_path, destination_path)?;
        }
    }
    Ok(())
}
