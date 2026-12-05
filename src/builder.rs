use crate::toolchain::ToolchainConfig;
use crate::{Error, Result};
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

mod commands;

const DEBUG_FLAGS: &str = "-g -O0";
const COMPILER_FLAGS: &str = "-fsanitize=address";
const LIBRARY_COMPILER_FLAGS: &str = "-fsanitize=address,fuzzer-no-link";
const COMPILER_COVERAGE_FLAGS: &str = "-fprofile-instr-generate -fcoverage-mapping ";
const FUTAG_ANALYZER_CHECKER: &str = "futag.FutagAnalyzer";
const FUTAG_CONSUMER_ANALYZER_CHECKER: &str = "futag.FutagConsumerAnalyzer";
const DISABLED_CHECKERS: &[&str] = &[
    "core",
    "security",
    "unix",
    "deadcode",
    "nullability",
    "cplusplus",
];

#[derive(Debug, Clone)]
pub struct BuilderConfig {
    pub library_root: PathBuf,
    pub toolchain: ToolchainConfig,
    pub flags: String,
    pub clean: bool,
    pub intercept: bool,
    pub build_path: String,
    pub install_path: String,
    pub analysis_path: String,
    pub processes: usize,
    pub build_ex_params: String,
}

impl BuilderConfig {
    pub fn new(library_root: impl Into<PathBuf>, toolchain: ToolchainConfig) -> Self {
        Self {
            library_root: library_root.into(),
            toolchain,
            flags: String::new(),
            clean: false,
            intercept: true,
            build_path: ".futag-build".to_owned(),
            install_path: ".futag-install".to_owned(),
            analysis_path: ".futag-analysis".to_owned(),
            processes: 4,
            build_ex_params: String::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ConsumerBuilderConfig {
    pub library_root: PathBuf,
    pub consumer_root: PathBuf,
    pub toolchain: ToolchainConfig,
    pub flags: String,
    pub clean: bool,
    pub build_path: String,
    pub consumer_report_path: String,
    pub db_filepath: String,
    pub processes: usize,
    pub build_ex_params: String,
}

impl ConsumerBuilderConfig {
    pub fn new(
        library_root: impl Into<PathBuf>,
        consumer_root: impl Into<PathBuf>,
        toolchain: ToolchainConfig,
    ) -> Self {
        Self {
            library_root: library_root.into(),
            consumer_root: consumer_root.into(),
            toolchain,
            flags: String::new(),
            clean: false,
            build_path: ".futag-build".to_owned(),
            consumer_report_path: ".futag-consumer".to_owned(),
            db_filepath: ".futag-analysis/futag-4consumer.json".to_owned(),
            processes: 4,
            build_ex_params: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct BuildReport {
    pub ok: bool,
    pub failed: Vec<String>,
    pub steps: BTreeMap<String, i32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnalysisReport {
    pub analysis_file: PathBuf,
    pub consumer_file: PathBuf,
    pub functions: usize,
    pub enums: usize,
    pub records: usize,
    pub typedefs: usize,
    pub compiled_files: usize,
}

#[derive(Debug)]
pub struct Builder {
    pub library_root: PathBuf,
    pub build_path: PathBuf,
    pub install_path: PathBuf,
    pub analysis_path: PathBuf,
    pub toolchain: ToolchainConfig,
    pub flags: String,
    pub intercept: bool,
    pub processes: usize,
    pub build_ex_params: String,
    pub build_status: BTreeMap<String, i32>,
}

#[derive(Debug)]
pub struct ConsumerBuilder {
    pub library_root: PathBuf,
    pub consumer_root: PathBuf,
    pub build_path: PathBuf,
    pub consumer_report_path: PathBuf,
    pub db_filepath: PathBuf,
    pub toolchain: ToolchainConfig,
    pub flags: String,
    pub processes: usize,
    pub build_ex_params: String,
    pub build_status: BTreeMap<String, i32>,
}

impl Builder {
    pub fn new(config: BuilderConfig) -> Result<Self> {
        let library_root = absolute_existing(
            &config.library_root,
            "-- [Futag]: Incorrect path to the library root",
        )?;
        let build_path = library_root.join(&config.build_path);
        let install_path = library_root.join(&config.install_path);
        let analysis_path = library_root.join(&config.analysis_path);
        if config.clean {
            clean_directory(&library_root, &build_path)?;
            clean_directory(&library_root, &install_path)?;
            clean_directory(&library_root, &analysis_path)?;
        }
        fs::create_dir_all(&build_path)?;
        fs::create_dir_all(&install_path)?;
        fs::create_dir_all(&analysis_path)?;
        let flags = if config.flags.is_empty() {
            format!("{DEBUG_FLAGS} {LIBRARY_COMPILER_FLAGS} {COMPILER_COVERAGE_FLAGS}")
        } else {
            config.flags
        };
        Ok(Self {
            library_root,
            build_path,
            install_path,
            analysis_path,
            toolchain: config.toolchain,
            flags,
            intercept: config.intercept,
            processes: config.processes,
            build_ex_params: config.build_ex_params,
            build_status: BTreeMap::new(),
        })
    }

    pub fn analyze(&self) -> Result<AnalysisReport> {
        let declarations =
            collect_named(&self.analysis_path, ".declaration-", ".futag-analyzer.json")?;
        let contexts = collect_named(&self.analysis_path, ".context-", ".futag-analyzer.json")?;
        let types = collect_named(&self.analysis_path, ".types-info-", ".futag-analyzer.json")?;
        let files = collect_named(&self.analysis_path, ".file-info-", ".futag-analyzer.json")?;
        let mut functions = BTreeMap::<String, Value>::new();
        for value in load_json_files(&declarations) {
            if let Some(object) = value.as_object() {
                for (hash, function) in object {
                    functions
                        .entry(hash.clone())
                        .or_insert_with(|| function.clone());
                }
            }
        }
        for value in load_json_files(&contexts) {
            let Some(object) = value.as_object() else {
                continue;
            };
            for (hash, context) in object {
                let Some(function) = functions.get_mut(hash) else {
                    continue;
                };
                let Some(existing) = function.get("call_contexts").and_then(Value::as_array) else {
                    continue;
                };
                let seen = existing
                    .iter()
                    .filter_map(|call| {
                        Some(format!(
                            "{}{}",
                            call.get("target_func_hash")?.as_str()?,
                            call.get("target_func_loc")?.as_str()?
                        ))
                    })
                    .collect::<HashSet<_>>();
                let Some(incoming) = context.get("call_contexts").and_then(Value::as_array) else {
                    continue;
                };
                let target = function
                    .get_mut("call_contexts")
                    .and_then(Value::as_array_mut)
                    .unwrap();
                for call in incoming {
                    let key = format!(
                        "{}{}",
                        call.get("target_func_hash")
                            .and_then(Value::as_str)
                            .unwrap_or(""),
                        call.get("target_func_loc")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                    );
                    if !seen.contains(&key) {
                        target.push(call.clone());
                    }
                }
            }
        }

        let mut enums = Vec::new();
        let mut records = Vec::new();
        let mut typedefs = Vec::new();
        for value in load_json_files(&types) {
            for enumeration in value
                .get("enums")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if !enums
                    .iter()
                    .any(|existing: &Value| existing.get("hash") == enumeration.get("hash"))
                {
                    enums.push(enumeration.clone());
                }
            }
            for record in value
                .get("records")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(existing) = records
                    .iter_mut()
                    .find(|existing: &&mut Value| existing.get("qname") == record.get("qname"))
                {
                    let incoming = record
                        .get("fields")
                        .and_then(Value::as_array)
                        .map_or(0, Vec::len);
                    let current = existing
                        .get("fields")
                        .and_then(Value::as_array)
                        .map_or(0, Vec::len);
                    if incoming > current {
                        existing["fields"] = record["fields"].clone();
                    }
                } else {
                    records.push(record.clone());
                }
            }
            for typedef in value
                .get("typedefs")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if !typedefs
                    .iter()
                    .any(|existing: &Value| existing.get("qname") == typedef.get("qname"))
                {
                    typedefs.push(typedef.clone());
                }
            }
        }

        let include = Regex::new(r#"^\s*#include\s*([<\"][//_\-\w.<>]+[>\"])\s*$"#).unwrap();
        let mut compiled_files = Vec::new();
        for path in files {
            let Some(value) = load_json_file(&path) else {
                continue;
            };
            let Some(filename) = value.get("file").and_then(Value::as_str) else {
                continue;
            };
            if filename.is_empty() {
                continue;
            }
            let source = fs::read_to_string(filename).unwrap_or_default();
            let includes = value
                .get("includes")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut headers = Vec::new();
            let mut include_paths = Vec::new();
            for line in source.lines() {
                let Some(capture) = include.captures(line).and_then(|captures| captures.get(1))
                else {
                    continue;
                };
                let header = capture.as_str();
                let inner = &header[1..header.len() - 1];
                for candidate in &includes {
                    let Some(candidate) = candidate.as_str() else {
                        continue;
                    };
                    if basename(inner) == basename(candidate) && candidate.contains(inner) {
                        headers.push(header.to_owned());
                        if header.starts_with('"') {
                            let path = absolute(Path::new(inner))?;
                            if let Some(parent) = path.parent() {
                                let parent = parent.to_string_lossy().into_owned();
                                if !include_paths.contains(&parent) {
                                    include_paths.push(parent);
                                }
                            }
                        }
                    }
                }
            }
            compiled_files.push(serde_json::json!({
                "filename": filename,
                "headers": headers,
                "include_paths": include_paths,
                "compiler_opts": value.get("compiler_opts").cloned().unwrap_or(Value::Null),
            }));
        }

        let contexts_by_function = match_call_contexts(&functions);
        let mut result_functions = Vec::new();
        let mut consumer_functions = Vec::new();
        for (hash, function) in &functions {
            let location = parse_location(
                function
                    .get("location")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
            );
            let contexts = contexts_by_function.get(hash).cloned().unwrap_or_default();
            result_functions.push(serde_json::json!({
                "name": function.get("name").cloned().unwrap_or(Value::Null),
                "qname": function.get("qname").cloned().unwrap_or(Value::Null),
                "hash": function.get("hash").cloned().unwrap_or(Value::Null),
                "is_simple": function.get("is_simple").cloned().unwrap_or(Value::Null),
                "func_type": function.get("func_type").cloned().unwrap_or(Value::Null),
                "access_type": function.get("access_type").cloned().unwrap_or(Value::Null),
                "storage_class": function.get("storage_class").cloned().unwrap_or(Value::Null),
                "parent_hash": function.get("parent_hash").cloned().unwrap_or(Value::Null),
                "return_type": function.get("return_type").cloned().unwrap_or(Value::Null),
                "gen_return_type": function.get("gen_return_type").cloned().unwrap_or(Value::Null),
                "params": function.get("params").cloned().unwrap_or(Value::Null),
                "fuzz_it": function.get("fuzz_it").cloned().unwrap_or(Value::Null),
                "is_variadic": function.get("is_variadic").cloned().unwrap_or(Value::Bool(false)),
                "contexts": contexts,
                "location": location,
            }));
            consumer_functions.push(serde_json::json!({
                "name": function.get("name").cloned().unwrap_or(Value::Null),
                "qname": function.get("qname").cloned().unwrap_or(Value::Null),
                "is_simple": function.get("is_simple").cloned().unwrap_or(Value::Null),
                "return_type": function.get("return_type").cloned().unwrap_or(Value::Null),
                "params": function.get("params").cloned().unwrap_or(Value::Null),
                "location": location,
            }));
        }
        let result = serde_json::json!({
            "functions": result_functions,
            "enums": enums,
            "records": records,
            "typedefs": typedefs,
            "compiled_files": compiled_files,
        });
        let consumer = serde_json::json!({
            "functions": consumer_functions,
            "enums": result["enums"].clone(),
            "records": result["records"].clone(),
            "typedefs": result["typedefs"].clone(),
        });
        let analysis_file = self.analysis_path.join("futag-analysis-result.json");
        let consumer_file = self.analysis_path.join("futag-4consumer.json");
        serde_json::to_writer(fs::File::create(&analysis_file)?, &result)?;
        serde_json::to_writer(fs::File::create(&consumer_file)?, &consumer)?;
        Ok(AnalysisReport {
            analysis_file,
            consumer_file,
            functions: result["functions"].as_array().map_or(0, Vec::len),
            enums: result["enums"].as_array().map_or(0, Vec::len),
            records: result["records"].as_array().map_or(0, Vec::len),
            typedefs: result["typedefs"].as_array().map_or(0, Vec::len),
            compiled_files: result["compiled_files"].as_array().map_or(0, Vec::len),
        })
    }

    pub fn finish_build(&mut self) -> Result<bool> {
        finish_build_status(&self.analysis_path, &self.build_status)
    }

    fn step(
        &mut self,
        name: &str,
        command: &[String],
        directory: &Path,
        environment: &[(String, String)],
        exit_on_fail: bool,
    ) -> Result<i32> {
        run_step(
            &mut self.build_status,
            &self.analysis_path,
            name,
            command,
            directory,
            environment,
            exit_on_fail,
        )
    }

    fn environment(&self, with_flags: bool) -> Vec<(String, String)> {
        build_environment(&self.toolchain, with_flags.then_some(self.flags.as_str()))
    }

    fn scan_build_args(&self, checker: Option<&str>, configs: &[String]) -> Result<Vec<String>> {
        scan_build_args(&self.toolchain, checker, configs)
    }

    fn extra_params(&self) -> Vec<String> {
        shlex::split(&self.build_ex_params).unwrap_or_default()
    }

    fn jobs(&self) -> Vec<String> {
        if self.processes > 1 {
            vec![format!("-j{}", self.processes)]
        } else {
            Vec::new()
        }
    }
}

impl ConsumerBuilder {
    pub fn new(config: ConsumerBuilderConfig) -> Result<Self> {
        let library_root = absolute_existing(
            &config.library_root,
            "-- [Futag]: Incorrect path to the library root",
        )?;
        let consumer_root = absolute_existing(
            &config.consumer_root,
            "-- [Futag]: Incorrect path to the consumer program",
        )?;
        let build_path = consumer_root.join(&config.build_path);
        let consumer_report_path = library_root.join(&config.consumer_report_path);
        let db_filepath = library_root.join(&config.db_filepath);
        if !db_filepath.exists() {
            return Err(Error::InvalidPath(format!(
                "-- [Futag] Error: analysis result of testing library not found: {}",
                db_filepath.display()
            )));
        }
        if config.clean {
            clean_directory(&consumer_root, &build_path)?;
            clean_directory(&library_root, &consumer_report_path)?;
        }
        fs::create_dir_all(&build_path)?;
        fs::create_dir_all(&consumer_report_path)?;
        Ok(Self {
            library_root,
            consumer_root,
            build_path,
            consumer_report_path,
            db_filepath,
            toolchain: config.toolchain,
            flags: if config.flags.is_empty() {
                format!("{DEBUG_FLAGS} {COMPILER_FLAGS}")
            } else {
                config.flags
            },
            processes: config.processes,
            build_ex_params: config.build_ex_params,
            build_status: BTreeMap::new(),
        })
    }

    pub fn analyze(&self) -> Result<PathBuf> {
        let files = collect_named(&self.consumer_report_path, "_", ".json")?;
        let contexts = load_json_files(&files).collect::<Vec<_>>();
        let output = self.consumer_report_path.join("futag-contexts.json");
        serde_json::to_writer(fs::File::create(&output)?, &contexts)?;
        Ok(output)
    }

    pub fn finish_build(&mut self) -> Result<bool> {
        finish_build_status(&self.consumer_report_path, &self.build_status)
    }

    fn consumer_configs(&self) -> Vec<String> {
        vec![
            format!(
                "{FUTAG_CONSUMER_ANALYZER_CHECKER}:consumer_report_path={}",
                self.consumer_report_path.display()
            ),
            format!(
                "{FUTAG_CONSUMER_ANALYZER_CHECKER}:db_filepath={}",
                self.db_filepath.display()
            ),
        ]
    }

    fn environment(&self) -> Vec<(String, String)> {
        build_environment(&self.toolchain, None)
    }

    fn scan_build_args(&self, checker: Option<&str>, configs: &[String]) -> Result<Vec<String>> {
        scan_build_args(&self.toolchain, checker, configs)
    }

    fn extra_params(&self) -> Vec<String> {
        shlex::split(&self.build_ex_params).unwrap_or_default()
    }

    fn jobs(&self) -> Vec<String> {
        if self.processes > 1 {
            vec![format!("-j{}", self.processes)]
        } else {
            Vec::new()
        }
    }

    fn step(
        &mut self,
        name: &str,
        command: &[String],
        directory: &Path,
        environment: &[(String, String)],
        exit_on_fail: bool,
    ) -> Result<i32> {
        run_step(
            &mut self.build_status,
            &self.consumer_report_path,
            name,
            command,
            directory,
            environment,
            exit_on_fail,
        )
    }
}

fn absolute(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

fn absolute_existing(path: &Path, message: &str) -> Result<PathBuf> {
    let path = absolute(path)?;
    if path.exists() {
        Ok(path)
    } else {
        Err(Error::InvalidPath(format!("{message}: {}", path.display())))
    }
}

fn clean_directory(root: &Path, path: &Path) -> Result<()> {
    if !path.exists() || path == root || !path.starts_with(root) {
        return Ok(());
    }
    fs::remove_dir_all(path)?;
    Ok(())
}

fn collect_named(root: &Path, prefix: &str, suffix: &str) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    collect_named_inner(root, prefix, suffix, &mut files)?;
    Ok(files)
}

fn collect_named_inner(
    root: &Path,
    prefix: &str,
    suffix: &str,
    files: &mut Vec<PathBuf>,
) -> Result<()> {
    if !root.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(root)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_named_inner(&path, prefix, suffix, files)?;
        } else {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if name.starts_with(prefix) && name.ends_with(suffix) {
                files.push(path);
            }
        }
    }
    Ok(())
}

fn load_json_file(path: &Path) -> Option<Value> {
    if fs::metadata(path).ok()?.len() == 0 {
        return None;
    }
    serde_json::from_slice::<Value>(&fs::read(path).ok()?)
        .ok()
        .filter(|value| !value.is_null())
}

fn load_json_files(paths: &[PathBuf]) -> impl Iterator<Item = Value> + '_ {
    paths.iter().filter_map(|path| load_json_file(path))
}

fn parse_location(location: &str) -> Value {
    let (fullpath, line) = location.rsplit_once(':').unwrap_or((location, ""));
    let path = Path::new(fullpath);
    serde_json::json!({
        "file": path.file_name().unwrap_or_default().to_string_lossy(),
        "line": line,
        "directory": path.parent().unwrap_or_else(|| Path::new("")).to_string_lossy(),
        "fullpath": fullpath,
    })
}

fn match_call_contexts(functions: &BTreeMap<String, Value>) -> HashMap<String, Vec<Value>> {
    let mut by_name: HashMap<String, Vec<String>> = HashMap::new();
    for (hash, function) in functions {
        if let Some(name) = function.get("name").and_then(Value::as_str) {
            by_name
                .entry(name.to_owned())
                .or_default()
                .push(hash.clone());
        }
    }
    let mut result = HashMap::new();
    for (caller_hash, caller) in functions {
        for call in caller
            .get("call_contexts")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let target_hash = call
                .get("target_func_hash")
                .and_then(Value::as_str)
                .unwrap_or("");
            let mut target = functions
                .contains_key(target_hash)
                .then_some(target_hash.to_owned());
            if target.is_none() {
                let name = call
                    .get("target_func_name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .rsplit("::")
                    .next()
                    .unwrap_or("");
                let args = call
                    .get("args_desc")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                let mut candidates = by_name.get(name).cloned().unwrap_or_default();
                candidates.retain(|hash| {
                    let function = &functions[hash];
                    function.get("qname").and_then(Value::as_str)
                        == call.get("target_func_name").and_then(Value::as_str)
                        || function.get("name").and_then(Value::as_str)
                            == call.get("target_func_name").and_then(Value::as_str)
                });
                let exact = candidates
                    .iter()
                    .filter(|hash| {
                        functions[*hash]
                            .get("params")
                            .and_then(Value::as_array)
                            .map_or(0, Vec::len)
                            == args
                    })
                    .cloned()
                    .collect::<Vec<_>>();
                let candidates = if exact.is_empty() {
                    candidates
                        .into_iter()
                        .filter(|hash| {
                            functions[&**hash]
                                .get("params")
                                .and_then(Value::as_array)
                                .map_or(0, Vec::len)
                                <= args
                        })
                        .collect::<Vec<_>>()
                } else {
                    exact
                };
                if candidates.len() == 1 {
                    target = Some(candidates[0].clone());
                }
            }
            if let Some(target) = target {
                let mut call = call.clone();
                call["caller_func_hash"] = caller
                    .get("hash")
                    .cloned()
                    .unwrap_or(Value::String(caller_hash.clone()));
                call["caller_func_name"] = caller.get("name").cloned().unwrap_or(Value::Null);
                result.entry(target).or_insert_with(Vec::new).push(call);
            }
        }
    }
    result
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn build_environment(toolchain: &ToolchainConfig, flags: Option<&str>) -> Vec<(String, String)> {
    let mut environment = Vec::new();
    if let Some(clang) = &toolchain.clang {
        environment.push(("CC".to_owned(), clang.to_string_lossy().into_owned()));
    }
    if let Some(clangpp) = &toolchain.clangpp {
        environment.push(("CXX".to_owned(), clangpp.to_string_lossy().into_owned()));
    }
    if let Some(flags) = flags {
        for name in ["CFLAGS", "CPPFLAGS", "LDFLAGS"] {
            environment.push((name.to_owned(), flags.to_owned()));
        }
    }
    environment
}

fn scan_build_args(
    toolchain: &ToolchainConfig,
    checker: Option<&str>,
    configs: &[String],
) -> Result<Vec<String>> {
    toolchain.require_scan_build()?;
    let mut args = vec![toolchain
        .scan_build
        .as_ref()
        .unwrap()
        .to_string_lossy()
        .into_owned()];
    for checker_name in DISABLED_CHECKERS {
        args.extend(["-disable-checker".to_owned(), (*checker_name).to_owned()]);
    }
    if let Some(checker) = checker {
        args.extend(["-enable-checker".to_owned(), checker.to_owned()]);
    }
    for config in configs {
        args.extend(["-analyzer-config".to_owned(), config.clone()]);
    }
    Ok(args)
}

fn run_step(
    status: &mut BTreeMap<String, i32>,
    status_dir: &Path,
    name: &str,
    command: &[String],
    directory: &Path,
    environment: &[(String, String)],
    exit_on_fail: bool,
) -> Result<i32> {
    if command.is_empty() {
        return Err(Error::Build("Empty build command".to_owned()));
    }
    let key = unique_step_name(status, name);
    let output = run_process(command, directory, environment)?;
    let code = output.status.code().unwrap_or(-1);
    status.insert(key, code);
    finish_build_status(status_dir, status)?;
    if code != 0 && exit_on_fail {
        return Err(Error::Build(format!(
            "Build step {name} failed with code {code}: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(code)
}

fn run_process(
    command: &[String],
    directory: &Path,
    environment: &[(String, String)],
) -> Result<Output> {
    Ok(Command::new(&command[0])
        .args(&command[1..])
        .current_dir(directory)
        .envs(environment.iter().cloned())
        .output()?)
}

fn unique_step_name(status: &BTreeMap<String, i32>, name: &str) -> String {
    if !status.contains_key(name) {
        return name.to_owned();
    }
    let mut index = 2;
    loop {
        let candidate = format!("{name}-{index}");
        if !status.contains_key(&candidate) {
            return candidate;
        }
        index += 1;
    }
}

fn finish_build_status(path: &Path, status: &BTreeMap<String, i32>) -> Result<bool> {
    let failed = status
        .iter()
        .filter(|(_, code)| **code != 0)
        .map(|(name, _)| name.clone())
        .collect::<Vec<_>>();
    let report = BuildReport {
        ok: failed.is_empty(),
        failed,
        steps: status.clone(),
    };
    fs::create_dir_all(path)?;
    serde_json::to_writer_pretty(fs::File::create(path.join("build-status.json"))?, &report)?;
    Ok(report.ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn location_parser_keeps_colons_in_path() {
        let location = parse_location("/src/C:/test.c:10");
        assert_eq!(location["file"], "test.c");
        assert_eq!(location["line"], "10");
        assert_eq!(location["directory"], "/src/C:");
    }

    #[test]
    fn repeated_steps_are_kept() {
        let mut status = BTreeMap::new();
        assert_eq!(unique_step_name(&status, "configure"), "configure");
        status.insert("configure".to_owned(), 0);
        assert_eq!(unique_step_name(&status, "configure"), "configure-2");
    }
}
