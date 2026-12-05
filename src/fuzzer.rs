use crate::toolchain::ToolchainConfig;
use crate::{Error, Result};
use regex::Regex;
use serde::Serialize;
use std::collections::hash_map::DefaultHasher;
use std::collections::HashSet;
use std::fs;
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, Clone)]
pub struct FuzzerConfig {
    pub fuzz_driver_path: PathBuf,
    pub toolchain: ToolchainConfig,
    pub fork: usize,
    pub totaltime: u64,
    pub timeout: u64,
    pub memlimit: u64,
    pub coverage: bool,
    pub leak: bool,
    pub gdb: bool,
    pub source_path: PathBuf,
    pub natch: bool,
}

impl FuzzerConfig {
    pub fn new(fuzz_driver_path: impl Into<PathBuf>, toolchain: ToolchainConfig) -> Self {
        Self {
            fuzz_driver_path: fuzz_driver_path.into(),
            toolchain,
            fork: 1,
            totaltime: 300,
            timeout: 10,
            memlimit: 2048,
            coverage: false,
            leak: false,
            gdb: false,
            source_path: PathBuf::new(),
            natch: false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct FuzzReport {
    pub targets: usize,
    pub crashes: usize,
    pub backtraces: usize,
    pub coverage: bool,
    pub svres: Option<PathBuf>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Location {
    pub line: String,
    pub col: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct StackFrame {
    pub function: String,
    pub file: String,
    pub location: Location,
    pub info: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RoleTrace {
    pub role: String,
    pub stack: Vec<StackFrame>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Backtrace {
    #[serde(rename = "warnClass")]
    pub warn_class: String,
    #[serde(rename = "warnID")]
    pub warn_id: String,
    pub msg: String,
    pub crash_line: String,
    pub crash_file: String,
    pub role_traces: Vec<RoleTrace>,
}

pub struct Fuzzer {
    config: FuzzerConfig,
    backtrace_hashes: HashSet<u64>,
}

#[derive(Debug, Clone, Copy)]
enum GdbPass {
    Trace,
    Types,
    Values,
}

impl Fuzzer {
    pub fn new(config: FuzzerConfig) -> Result<Self> {
        if !config.fuzz_driver_path.exists() {
            return Err(Error::InvalidPath(
                "-- [Futag]: Incorrect path to fuzz-drivers".to_owned(),
            ));
        }
        if config.gdb && !executable_in_path("gdb") {
            return Err(Error::InvalidPath(
                "-- [Futag]: GDB is not found in your system, Futag can not debug with GDB"
                    .to_owned(),
            ));
        }
        let mut config = config;
        config.fuzz_driver_path = absolute(&config.fuzz_driver_path)?;
        Ok(Self {
            config,
            backtrace_hashes: HashSet::new(),
        })
    }

    pub fn error_id(value: &str) -> String {
        value
            .chars()
            .map(|character| character as u64)
            .sum::<u64>()
            .to_string()
    }

    pub fn xml_escape(value: &str) -> String {
        value
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\n', " ")
    }

    pub fn parse_crash_log(path: impl AsRef<Path>) -> Result<(Option<Backtrace>, String)> {
        let lines = fs::read_to_string(path)?;
        let error = Regex::new(r"^==\d*==ERROR: (\w*): (.*) on.*$")?;
        let summary = Regex::new(r"^SUMMARY: \w*: (.*)$")?;
        let traceback =
            Regex::new(r"^ *#(\d*) \d.\w* in ([\w:_\[\]()&<> *,]*) ([/\w\d\-._]*):(\d*:?\d*)$")?;
        let tracepass =
            Regex::new(r"^ *#(\d*) \d.\w* in ([\w:_\[\]()&<> *,]*) ([\(\)+/\w\d\-._]*)$")?;
        let location_pattern = Regex::new(r"(\d*):(\d*)")?;
        let artifact_pattern = Regex::new(r"^Running: (.*)$")?;
        let llvm = Regex::new(r"^.*\/llvm-11.1.0\/.*$")?;
        let libc = Regex::new(r"^.*libc-start.c.*$")?;
        let runtime = Regex::new(r"^.*compiler-rt/lib/.*$")?;

        let mut parsing_error = false;
        let mut stack = Vec::new();
        let mut warn_class = String::new();
        let mut msg = String::new();
        let mut role_traces = Vec::new();
        let mut role = String::new();
        let mut crash_file = String::new();
        let mut crash_line = String::new();
        let mut artifact_file = String::new();
        let mut backtrace = None;

        for raw in lines.lines() {
            let line = raw.trim_end_matches('\r');
            if let Some(capture) = artifact_pattern.captures(line) {
                artifact_file = capture[1].to_owned();
            }
            if let Some(capture) = error.captures(line) {
                parsing_error = true;
                warn_class = capture[1].to_owned();
                msg = capture[2].to_owned();
                continue;
            }
            if summary.is_match(line) {
                parsing_error = false;
                if !role_traces.is_empty() {
                    let warn_id =
                        Self::error_id(&format!("{warn_class}{msg}{crash_file}{crash_line}"));
                    backtrace = Some(Backtrace {
                        warn_class: warn_class.clone(),
                        warn_id,
                        msg: msg.clone(),
                        crash_line: crash_line.clone(),
                        crash_file: crash_file.clone(),
                        role_traces: role_traces.clone(),
                    });
                    crash_file.clear();
                    crash_line.clear();
                    role_traces.clear();
                }
            }
            if !parsing_error {
                continue;
            }
            if let Some(capture) = traceback.captures(line) {
                if llvm.is_match(line) || libc.is_match(line) || runtime.is_match(line) {
                    continue;
                }
                let raw_location = capture[4].to_owned();
                let location = location_pattern.captures(&raw_location).map_or_else(
                    || Location {
                        line: raw_location.clone(),
                        col: "0".to_owned(),
                    },
                    |location| Location {
                        line: location[1].to_owned(),
                        col: location[2].to_owned(),
                    },
                );
                if crash_line.is_empty() {
                    crash_line = location.line.clone();
                }
                if crash_file.is_empty() {
                    crash_file = capture[3].to_owned();
                }
                stack.insert(
                    0,
                    StackFrame {
                        function: capture[2].to_owned(),
                        file: capture[3].to_owned(),
                        location,
                        info: String::new(),
                    },
                );
            } else if tracepass.is_match(line) {
                continue;
            } else if line.is_empty() {
                if !stack.is_empty() {
                    role_traces.push(RoleTrace {
                        role: role.clone(),
                        stack: stack.clone(),
                    });
                    stack.clear();
                    role.clear();
                }
            } else {
                role = raw.to_owned();
            }
        }
        Ok((backtrace, artifact_file))
    }

    pub fn fuzz(&mut self, extra_param: &str) -> Result<FuzzReport> {
        let mut report = FuzzReport {
            coverage: self.config.coverage,
            ..FuzzReport::default()
        };
        let succeeded = self.config.fuzz_driver_path.join("succeeded");
        if !succeeded.exists() {
            report.errors.push(format!(
                "Directory '{}' not found. Ensure compile_targets() ran successfully",
                succeeded.display()
            ));
            return Ok(report);
        }
        let mut targets = Vec::new();
        collect_extensions(&succeeded, "out", &mut targets)?;
        targets.sort();
        for target in targets {
            report.targets += 1;
            if let Err(error) = self.run_target(&target, extra_param, &mut report) {
                report.errors.push(error.to_string());
            }
        }
        if self.config.coverage {
            if let Err(error) = self.build_overall_coverage() {
                report.errors.push(error.to_string());
            }
        }
        report.svres = self.finalize_svres()?;
        Ok(report)
    }

    fn run_target(
        &mut self,
        target: &Path,
        extra_param: &str,
        report: &mut FuzzReport,
    ) -> Result<()> {
        let directory = target
            .parent()
            .unwrap_or(&self.config.fuzz_driver_path)
            .to_path_buf();
        let mut command = Command::new(target);
        if self.config.natch {
            if let Some(corpus) = natch_corpus(target) {
                command.arg(corpus);
            }
        }
        if self.config.fork > 1 {
            command.arg(format!("-fork={}", self.config.fork));
            command.arg("-ignore_crashes=1");
        }
        command
            .arg(format!("-timeout={}", self.config.timeout))
            .arg(format!("-rss_limit_mb={}", self.config.memlimit))
            .arg(format!("-max_total_time={}", self.config.totaltime))
            .arg(format!("-artifact_prefix={}/", directory.display()));
        command.args(
            extra_param
                .split(' ')
                .filter(|argument| !argument.is_empty()),
        );
        command.envs(self.environment(target));
        let output = command.output()?;
        if !output.status.success() && output.status.code().is_none() {
            return Err(Error::Build(format!(
                "Fuzz target terminated by signal: {}",
                target.display()
            )));
        }
        let mut crashes = Vec::new();
        collect_crashes(&directory, &mut crashes)?;
        for crash in crashes {
            report.crashes += 1;
            let log = directory.join(format!(
                "{}.log",
                crash.file_stem().unwrap_or_default().to_string_lossy()
            ));
            let stderr = fs::File::create(&log)?;
            Command::new(target)
                .arg(&crash)
                .envs(self.environment(target))
                .stdout(Stdio::null())
                .stderr(Stdio::from(stderr))
                .output()?;
            if let Some(backtrace) = self.parse_and_record(target, &log)? {
                self.write_svres(&backtrace)?;
                report.backtraces += 1;
            }
        }
        if self.config.coverage {
            self.build_single_coverage(target, &directory)?;
        }
        Ok(())
    }

    fn environment(&self, target: &Path) -> Vec<(String, String)> {
        let mut environment = Vec::new();
        if !self.config.leak {
            environment.push(("ASAN_OPTIONS".to_owned(), "detect_leaks=0".to_owned()));
        }
        if let Some(symbolizer) = &self.config.toolchain.llvm_symbolizer {
            environment.push((
                "ASAN_SYMBOLIZER_PATH".to_owned(),
                symbolizer.to_string_lossy().into_owned(),
            ));
        }
        if self.config.coverage {
            environment.push((
                "LLVM_PROFILE_FILE".to_owned(),
                format!("{}.profraw", target.display()),
            ));
        }
        environment
    }

    fn parse_and_record(&self, target: &Path, log: &Path) -> Result<Option<Backtrace>> {
        let (mut backtrace, artifact) = Self::parse_crash_log(log)?;
        if self.config.gdb {
            if let Some(mut value) = backtrace.take() {
                value = self.run_gdb_debug(target, &artifact, value)?;
                backtrace = Some(value);
            }
        }
        Ok(backtrace)
    }

    fn run_gdb_debug(
        &self,
        target: &Path,
        artifact: &str,
        mut backtrace: Backtrace,
    ) -> Result<Backtrace> {
        if backtrace.role_traces.is_empty() {
            return Ok(backtrace);
        }
        let directory = std::env::temp_dir().join(format!("futag-gdb-{}", std::process::id()));
        fs::create_dir_all(&directory)?;
        self.gdb_pass(target, artifact, &backtrace, &directory, GdbPass::Trace)?;
        self.gdb_pass(target, artifact, &backtrace, &directory, GdbPass::Types)?;
        self.gdb_pass(target, artifact, &backtrace, &directory, GdbPass::Values)?;
        for (role_index, trace) in backtrace.role_traces.iter_mut().enumerate() {
            for (stack_index, frame) in trace.stack.iter_mut().enumerate() {
                let path = directory.join(format!("values_{}_{}", role_index + 1, stack_index + 1));
                if let Ok(values) = fs::read_to_string(path) {
                    if values.contains("Error in sourced command file") {
                        return Err(Error::Build(values));
                    }
                    frame.info = values
                        .chars()
                        .map(|character| Self::xml_escape(&character.to_string()))
                        .collect();
                }
            }
        }
        let _ = fs::remove_dir_all(directory);
        Ok(backtrace)
    }

    fn gdb_pass(
        &self,
        target: &Path,
        artifact: &str,
        backtrace: &Backtrace,
        directory: &Path,
        pass: GdbPass,
    ) -> Result<()> {
        let mut script = vec![
            format!("file {}", target.display()),
            format!("set args {artifact}"),
            "set pagination off".to_owned(),
            "set logging off".to_owned(),
        ];
        let variable = Regex::new(r"^([a-zA-Z_0-9]*) = .*$")?;
        let pointer = Regex::new(r"^([a-zA-Z_0-9]*) = 0x.*$")?;
        let empty = Regex::new(r"^(.*) = 0x[0-9]$")?;
        let error = Regex::new(r"^([a-zA-Z_0-9]*) = .*(<error:).*$")?;
        for (role_index, trace) in backtrace.role_traces.iter().enumerate() {
            for (stack_index, frame) in trace.stack.iter().enumerate() {
                let role = role_index + 1;
                let stack = stack_index + 1;
                let stem = match pass {
                    GdbPass::Trace => format!("trace_{role}_{stack}"),
                    GdbPass::Types => format!("types_{role}_{stack}"),
                    GdbPass::Values => format!("values_{role}_{stack}"),
                };
                script.push(format!(
                    "set logging file {}",
                    directory.join(stem).display()
                ));
                script.push("set logging overwrite on".to_owned());
                script.push(format!("b {}:{}", frame.file, frame.location.line));
                script.push(if stack == 1 {
                    "r".to_owned()
                } else {
                    "c".to_owned()
                });
                script.push("set logging on".to_owned());
                match pass {
                    GdbPass::Trace => {
                        script.push("info args".to_owned());
                        script.push("info local".to_owned());
                    }
                    GdbPass::Types => {
                        let path = directory.join(format!("trace_{role}_{stack}"));
                        for line in fs::read_to_string(path).unwrap_or_default().lines() {
                            if let Some(capture) = variable.captures(line) {
                                script.push(format!("echo {}: \n", &capture[1]));
                                script.push(format!("ptype {}", &capture[1]));
                                script.push("echo \n".to_owned());
                            }
                        }
                    }
                    GdbPass::Values => {
                        let trace_path = directory.join(format!("trace_{role}_{stack}"));
                        let types_path = directory.join(format!("types_{role}_{stack}"));
                        let types = fs::read_to_string(types_path).unwrap_or_default();
                        for line in fs::read_to_string(trace_path).unwrap_or_default().lines() {
                            let Some(capture) = variable.captures(line) else {
                                continue;
                            };
                            let name = &capture[1];
                            let is_pointer = pointer.is_match(line)
                                && !empty.is_match(line)
                                && !error.is_match(line);
                            let is_void = types.lines().any(|line| {
                                line.split_once(':').is_some_and(|(variable, value)| {
                                    variable == name
                                        && value
                                            .split(" = ")
                                            .nth(1)
                                            .is_some_and(|value| value.trim() == "void *")
                                })
                            });
                            script.push(format!("output \"value of {name}:\" \n"));
                            if is_pointer && !is_void {
                                script.push(format!("output *{name} \n"));
                            } else {
                                script.push(format!("output {name} \n"));
                            }
                            script.push("output \"; \"\n".to_owned());
                        }
                    }
                }
                script.push("set logging off".to_owned());
            }
        }
        script.push("quit".to_owned());
        fs::write(directory.join(".gdbinit"), script.join("\n") + "\n")?;
        let output = Command::new("timeout")
            .args(["10", "gdb", "-q", "-iex"])
            .arg(format!("set auto-load safe-path {}", directory.display()))
            .current_dir(directory)
            .output()?;
        if !output.status.success() {
            return Err(Error::Build(format!(
                "GDB pass failed: {}",
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        Ok(())
    }

    fn backtrace_hash(backtrace: &Backtrace) -> u64 {
        let mut hasher = DefaultHasher::new();
        backtrace.warn_id.hash(&mut hasher);
        for trace in &backtrace.role_traces {
            for frame in &trace.stack {
                frame.file.hash(&mut hasher);
                frame.location.line.hash(&mut hasher);
                frame.location.col.hash(&mut hasher);
            }
        }
        hasher.finish()
    }

    fn write_svres(&mut self, backtrace: &Backtrace) -> Result<()> {
        let hash = Self::backtrace_hash(backtrace);
        if !self.backtrace_hashes.insert(hash) {
            return Ok(());
        }
        let directory = std::env::current_dir()?;
        let mut explanation = String::new();
        for trace in &backtrace.role_traces {
            let mut locations = String::new();
            for frame in &trace.stack {
                locations.push_str(&format!(
                    "<LocInfo file=\"{}\" line=\"{}\" spec=\"false\" info=\"{}\" col=\"{}\"/>",
                    frame.file, frame.location.line, frame.info, frame.location.col
                ));
            }
            explanation.push_str(&format!(
                "<RoleTraceInfo role=\"{}\"><locations>{}</locations></RoleTraceInfo>",
                trace.role, locations
            ));
        }
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(directory.join("warning_info.svres"))?
            .write_all(format!(
                "<WarnInfo id=\"{}\" warnClass=\"{}\" line=\"{}\" file=\"{}\" msg=\"{}\" status=\"Default\" details=\"\" comment=\"\" function=\"\" mtid=\"\" tool=\"\" lang=\"\" flags=\"0\" tags=\"\"/>",
                backtrace.warn_id, backtrace.warn_class, backtrace.crash_line, backtrace.crash_file, backtrace.msg
            ).as_bytes())?;
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(directory.join("warning_info_ex.svres"))?
            .write_all(format!(
                "<WarnInfoEx id=\"{}\" zRate=\"0.0\"><traces>{}</traces><userAttributes class=\"tree-map\"><entry><string>.comment</string><string></string></entry><entry><string>.status</string><string>Default</string></entry></userAttributes></WarnInfoEx>",
                backtrace.warn_id, explanation
            ).as_bytes())?;
        Ok(())
    }

    fn finalize_svres(&self) -> Result<Option<PathBuf>> {
        let Some(template) = &self.config.toolchain.svres_template else {
            return Ok(None);
        };
        let directory = std::env::current_dir()?;
        let warning = directory.join("warning_info.svres");
        let explanation = directory.join("warning_info_ex.svres");
        if !warning.exists() || !explanation.exists() {
            return Ok(None);
        }
        let contents = fs::read_to_string(template)?
            .replace("WARNING_INFO", &fs::read_to_string(&warning)?)
            .replace(
                "WARNINGINFO_EXPLAINATION",
                &fs::read_to_string(&explanation)?,
            );
        let output = self.config.fuzz_driver_path.join("futag.svres");
        fs::write(&output, contents)?;
        fs::remove_file(warning)?;
        fs::remove_file(explanation)?;
        Ok(Some(output))
    }

    fn build_single_coverage(&self, target: &Path, directory: &Path) -> Result<()> {
        let profdata = required_tool(&self.config.toolchain.llvm_profdata, "llvm-profdata")?;
        let cov = required_tool(&self.config.toolchain.llvm_cov, "llvm-cov")?;
        let raw = format!("{}.profraw", target.display());
        let data = format!("{}.profdata", target.display());
        run_tool(Command::new(profdata).args(["merge", "-sparse", &raw, "-o", &data]))?;
        let report = Command::new(cov)
            .args(["report", "-instr-profile", &data, "--object"])
            .arg(target)
            .output()?;
        fs::write(format!("{}.coverage.csv", target.display()), report.stdout)?;
        let mut show = Command::new(cov);
        show.args(["show", "-format=html", "-instr-profile", &data])
            .arg(format!("-output-dir={}", directory.display()))
            .arg("-object")
            .arg(target);
        if !self.config.source_path.as_os_str().is_empty() {
            show.arg("--sources").arg(&self.config.source_path);
        }
        run_tool(&mut show)?;
        let index = directory.join("index.html");
        if index.exists() {
            fs::rename(index, format!("{}.html", target.display()))?;
        }
        Ok(())
    }

    fn build_overall_coverage(&self) -> Result<()> {
        let profdata = required_tool(&self.config.toolchain.llvm_profdata, "llvm-profdata")?;
        let cov = required_tool(&self.config.toolchain.llvm_cov, "llvm-cov")?;
        let mut raw = Vec::new();
        collect_extensions(&self.config.fuzz_driver_path, "profraw", &mut raw)?;
        if raw.is_empty() {
            return Ok(());
        }
        let data = self
            .config
            .fuzz_driver_path
            .join("futag-fuzz-result.profdata");
        let mut merge = Command::new(profdata);
        merge
            .arg("merge")
            .arg("-sparse")
            .args(&raw)
            .arg("-o")
            .arg(&data);
        run_tool(&mut merge)?;
        let objects = raw
            .iter()
            .map(|path| path.with_extension(""))
            .collect::<Vec<_>>();
        let mut report = Command::new(cov);
        report.arg("report");
        for object in &objects {
            report.arg("-object").arg(object);
        }
        report.arg(format!("-instr-profile={}", data.display()));
        if !self.config.source_path.as_os_str().is_empty() {
            report.arg("--sources").arg(&self.config.source_path);
        }
        let output = report.output()?;
        fs::write(
            self.config
                .fuzz_driver_path
                .join("futag-coverage-report.csv"),
            output.stdout,
        )?;
        let mut show = Command::new(cov);
        show.args(["show", "-format=html"])
            .arg(format!("-instr-profile={}", data.display()))
            .arg(format!(
                "-output-dir={}",
                self.config.fuzz_driver_path.display()
            ));
        for object in &objects {
            show.arg("-object").arg(object);
        }
        if !self.config.source_path.as_os_str().is_empty() {
            show.arg("--sources").arg(&self.config.source_path);
        }
        run_tool(&mut show)
    }
}

fn absolute(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

fn executable_in_path(name: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path).any(|directory| {
            let candidate = directory.join(name);
            candidate.is_file()
        })
    })
}

fn required_tool<'a>(path: &'a Option<PathBuf>, name: &str) -> Result<&'a Path> {
    path.as_deref()
        .filter(|path| path.exists())
        .ok_or_else(|| Error::InvalidPath(format!("{name} not found in toolchain config")))
}

fn run_tool(command: &mut Command) -> Result<()> {
    let output = command.output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(Error::Build(format!(
            "Coverage tool failed with code {}: {}",
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stderr)
        )))
    }
}

fn collect_extensions(root: &Path, extension: &str, output: &mut Vec<PathBuf>) -> Result<()> {
    if !root.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(root)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_extensions(&path, extension, output)?;
        } else if path.extension().and_then(|value| value.to_str()) == Some(extension) {
            output.push(path);
        }
    }
    Ok(())
}

fn collect_crashes(root: &Path, output: &mut Vec<PathBuf>) -> Result<()> {
    if !root.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(root)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_crashes(&path, output)?;
        } else if path
            .file_name()
            .and_then(|value| value.to_str())
            .is_some_and(|name| name.starts_with("crash-"))
        {
            output.push(path);
        }
    }
    Ok(())
}

pub fn natch_corpus(target: &Path) -> Option<PathBuf> {
    let ancestors = target.ancestors().collect::<Vec<_>>();
    let root = ancestors.get(4)?;
    let function = ancestors
        .get(2)?
        .file_stem()?
        .to_string_lossy()
        .replace("anonymous_", "");
    Some(root.join("Natch_corpus").join(function))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_and_xml_are_stable() {
        assert_eq!(Fuzzer::error_id("test error"), "1034");
        assert_eq!(
            Fuzzer::xml_escape("a & <b> \"c\"\n"),
            "a &amp; &lt;b&gt; &quot;c&quot; "
        );
    }

    #[test]
    fn natch_corpus_uses_function_directory() {
        let path =
            Path::new("/tmp/futag-fuzz-drivers/succeeded/function/function.1/function.1.out");
        assert_eq!(
            natch_corpus(path),
            Some(PathBuf::from(
                "/tmp/futag-fuzz-drivers/Natch_corpus/function"
            ))
        );
    }
}
