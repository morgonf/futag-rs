use crate::analysis::{Analysis, EnumRecord, Function, GenTypeInfo, ParamUsage, Parameter, Record};
use crate::toolchain::{TargetType, ToolchainConfig};
use crate::{Error, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::OnceLock;

mod backend;
mod callstack;
mod compiler;
mod context;
mod natch;
pub use callstack::{CallstackFrame, CallstackLocation, CallstackTarget};
pub use compiler::{CompileOptions, CompileReport};
pub use context::{
    consumer_selected, ConsumerContext, ContextArgument, ContextCall, ContextGenerationOptions,
    ContextItem, ContextReport, ContextStats, ARG_INIT_CONST, ARG_INIT_FUNCCALL, ARG_INIT_UNKNOWN,
    ARG_INIT_VARADDR, ARG_INIT_VARREF,
};
pub use natch::{NatchGenerator, NatchTargetFunction};

pub const GEN_BUILTIN: u8 = 0;
pub const GEN_CSTRING: u8 = 1;
pub const GEN_WSTRING: u8 = 2;
pub const GEN_CXXSTRING: u8 = 3;
pub const GEN_ENUM: u8 = 4;
pub const GEN_ARRAY: u8 = 5;
pub const GEN_VOID: u8 = 6;
pub const GEN_QUALIFIER: u8 = 7;
pub const GEN_POINTER: u8 = 8;
pub const GEN_STRUCT: u8 = 9;
pub const GEN_UNION: u8 = 10;
pub const GEN_CLASS: u8 = 11;
pub const GEN_INCOMPLETE: u8 = 12;
pub const GEN_FUNCTION: u8 = 13;
pub const GEN_INPUT_FILE: u8 = 14;
pub const GEN_OUTPUT_FILE: u8 = 15;
pub const GEN_CFILE: u8 = 17;
pub const GEN_UNKNOWN: u8 = 18;
pub const GEN_REFSTRING: u8 = 19;

const FUNC_CXXMETHOD: u8 = 0;
const FUNC_CONSTRUCTOR: u8 = 1;
const FUNC_DEFAULT_CONSTRUCTOR: u8 = 2;
const FUNC_GLOBAL: u8 = 4;
const FUNC_STATIC: u8 = 5;
const FUNC_UNKNOW_RECORD: u8 = 6;
const AS_PUBLIC: u8 = 0;
const AS_NONE: u8 = 3;
const SC_STATIC: u8 = 2;
const CLASS_RECORD: u8 = 0;
const STRUCT_RECORD: u8 = 2;
const SIZE_LIMIT: u64 = 65536;

const LIBFUZZER_PREFIX: &str =
    "extern \"C\" int LLVMFuzzerTestOneInput(uint8_t * Fuzz_Data, size_t Fuzz_Size){\n";
const LIBFUZZER_SUFFIX: &str = "    return 0;\n}";
const AFLPLUSPLUS_PREFIX: &str = concat!(
    r#"__AFL_FUZZ_INIT();

main() {
// anything else here, e.g. command line arguments, initialization, etc.

#ifdef __AFL_HAVE_MANUAL_CONTROL
    __AFL_INIT();
#endif

unsigned char *Fuzz_Data = __AFL_FUZZ_TESTCASE_BUF;  // must be after __AFL_INIT and before __AFL_LOOP!

while (__AFL_LOOP(10000)) {
    int Fuzz_Size = __AFL_FUZZ_TESTCASE_LEN;  // don't use the macro directly in a call!
"#,
    "    \n",
    r#"    // check for a required/useful minimum input length
"#
);
const AFLPLUSPLUS_SUFFIX: &str = "\n  }\n  return 0;\n}";

#[derive(Debug, Clone, Default)]
struct GeneratorState {
    gen_this_function: bool,
    gen_lines: Vec<String>,
    buffer_size: Vec<String>,
    gen_free: Vec<String>,
    dyn_cstring_size_idx: usize,
    dyn_cxxstring_size_idx: usize,
    dyn_wstring_size_idx: usize,
    file_idx: usize,
    var_function_idx: usize,
    param_list: Vec<String>,
    curr_func_log: String,
    header: Vec<String>,
}

impl GeneratorState {
    fn reset(&mut self) {
        *self = Self {
            gen_this_function: true,
            ..Self::default()
        };
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GenResult {
    pub gen_lines: Vec<String>,
    pub gen_free: Vec<String>,
    pub buffer_size: Vec<String>,
}

impl GenResult {
    fn lines(lines: Vec<String>) -> Self {
        Self {
            gen_lines: lines,
            ..Self::default()
        }
    }

    fn append(&mut self, other: Self) {
        self.buffer_size.extend(other.buffer_size);
        self.gen_lines.extend(other.gen_lines);
        self.gen_free.extend(other.gen_free);
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum GeneratorBackend {
    #[default]
    Memcpy,
    FuzzDataProvider,
    BlobStamper,
    Natch,
}

impl FromStr for GeneratorBackend {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "memcpy" => Ok(Self::Memcpy),
            "fdp" => Ok(Self::FuzzDataProvider),
            "blob" => Ok(Self::BlobStamper),
            "natch" => Ok(Self::Natch),
            _ => Err(Error::InvalidConfig(format!(
                "Unknown generator backend: {value}"
            ))),
        }
    }
}

#[derive(Debug, Clone)]
pub struct GeneratorConfig {
    pub library_root: PathBuf,
    pub backend: GeneratorBackend,
    pub target_type: TargetType,
    pub json_file: Option<PathBuf>,
    pub output_path: String,
    pub build_path: String,
    pub install_path: String,
    pub delimiter: String,
    pub exclude_headers: Vec<String>,
    pub alter_compiler: Option<String>,
    pub toolchain: ToolchainConfig,
    pub clean_output: bool,
}

impl GeneratorConfig {
    pub fn new(library_root: impl Into<PathBuf>) -> Self {
        Self {
            library_root: library_root.into(),
            backend: GeneratorBackend::Memcpy,
            target_type: TargetType::LibFuzzer,
            json_file: None,
            output_path: "futag-fuzz-drivers".to_owned(),
            build_path: ".futag-build".to_owned(),
            install_path: ".futag-install".to_owned(),
            delimiter: ".".to_owned(),
            exclude_headers: Vec::new(),
            alter_compiler: None,
            toolchain: ToolchainConfig::for_generation_only(),
            clean_output: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct GenerationOptions {
    pub anonymous: bool,
    pub from_list: Option<PathBuf>,
    pub max_wrappers: usize,
    pub max_functions: usize,
    pub internal_contexts: bool,
}

impl Default for GenerationOptions {
    fn default() -> Self {
        Self {
            anonymous: false,
            from_list: None,
            max_wrappers: 10,
            max_functions: 10000,
            internal_contexts: false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ResultReport {
    #[serde(rename = "C_generated_functions")]
    pub c_generated_functions: Vec<String>,
    #[serde(rename = "Cplusplus_static_class_methods")]
    pub cplusplus_static_class_methods: Vec<String>,
    #[serde(rename = "Cplusplus_usual_class_methods")]
    pub cplusplus_usual_class_methods: Vec<String>,
    #[serde(rename = "Cplusplus_anonymous_class_methods")]
    pub cplusplus_anonymous_class_methods: Vec<String>,
    #[serde(rename = "C_unknown_functions")]
    pub c_unknown_functions: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_stats: Option<BTreeMap<String, usize>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompilerKind {
    Cc,
    Cxx,
}

#[derive(Debug, Clone)]
pub struct CompileCommand {
    compiler: CompilerKind,
    pub command: String,
    pub file: String,
    pub location: String,
}

impl CompileCommand {
    fn fallback(file: &str) -> Self {
        Self {
            compiler: if file.split('.').next_back() == Some("c") {
                CompilerKind::Cc
            } else {
                CompilerKind::Cxx
            },
            command: String::new(),
            file: file.to_owned(),
            location: String::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct Release {
    name: String,
}

enum ObjectGeneration {
    ByValue,
    Skip,
    Generated(GenResult),
}

pub struct Generator {
    pub library_root: PathBuf,
    pub output_path: PathBuf,
    pub tmp_output_path: PathBuf,
    pub succeeded_path: PathBuf,
    pub failed_path: PathBuf,
    pub build_path: PathBuf,
    pub install_path: PathBuf,
    pub analysis: Analysis,
    pub toolchain: ToolchainConfig,
    backend: GeneratorBackend,
    target_type: TargetType,
    delimiter: String,
    exclude_headers: Vec<String>,
    pub alter_compiler: Option<String>,
    state: GeneratorState,
    gen_anonymous: bool,
    var_idx: usize,
    max_wrappers: usize,
    internal_contexts: bool,
    object_stats: BTreeMap<String, usize>,
    compile_commands: HashMap<String, CompileCommand>,
    calls_by_caller: Option<HashMap<String, HashSet<String>>>,
    sig_releasers: HashMap<String, Option<Release>>,
    last_string_name: String,
    context_exit_lines: Vec<String>,
}

impl Generator {
    pub fn new(config: GeneratorConfig) -> Result<Self> {
        if !config.library_root.exists() {
            return Err(Error::InvalidPath(
                "-- [Futag]: Incorrect path to the library root".to_owned(),
            ));
        }
        let library_root = absolute(&config.library_root)?;
        let json_file = match config.json_file {
            Some(path) if path.exists() => path,
            _ => library_root.join(".futag-analysis/futag-analysis-result.json"),
        };
        let analysis = Analysis::load(&json_file)?;

        if config.clean_output {
            clean_output_dirs(
                &library_root,
                &[&config.output_path, &format!(".{}", config.output_path)],
            )?;
        }

        let output_path = library_root.join(&config.output_path);
        let tmp_output_path = library_root.join(format!(".{}", config.output_path));
        let succeeded_path = output_path.join("succeeded");
        let failed_path = output_path.join("failed");
        fs::create_dir_all(&succeeded_path)?;
        fs::create_dir_all(&failed_path)?;
        fs::create_dir_all(&tmp_output_path)?;

        let build_path = library_root.join(&config.build_path);
        if !build_path.exists() {
            return Err(Error::InvalidPath(
                "-- [Futag]: Incorrect path to the library build path".to_owned(),
            ));
        }
        let install_path = library_root.join(&config.install_path);
        if !install_path.exists() {
            return Err(Error::InvalidPath(
                "-- [Futag]: Incorrect path to the library install path".to_owned(),
            ));
        }
        let compile_commands = load_compile_commands(&build_path)?;

        Ok(Self {
            library_root,
            output_path,
            tmp_output_path,
            succeeded_path,
            failed_path,
            build_path,
            install_path,
            analysis,
            toolchain: config.toolchain,
            backend: config.backend,
            target_type: config.target_type,
            delimiter: config.delimiter,
            exclude_headers: config.exclude_headers,
            alter_compiler: config.alter_compiler,
            state: GeneratorState::default(),
            gen_anonymous: false,
            var_idx: 0,
            max_wrappers: 10,
            internal_contexts: false,
            object_stats: BTreeMap::new(),
            compile_commands,
            calls_by_caller: None,
            sig_releasers: HashMap::new(),
            last_string_name: String::new(),
            context_exit_lines: Vec::new(),
        })
    }

    fn default_headers(&self) -> &'static [&'static str] {
        match self.backend {
            GeneratorBackend::Memcpy | GeneratorBackend::Natch => &[
                "stdio.h", "stddef.h", "time.h", "stdlib.h", "string.h", "stdint.h",
            ],
            GeneratorBackend::FuzzDataProvider | GeneratorBackend::BlobStamper => &[
                "stdio.h",
                "stddef.h",
                "time.h",
                "stdlib.h",
                "string.h",
                "stdint.h",
                "fuzzer/FuzzedDataProvider.h",
            ],
        }
    }

    fn append_gen(&mut self, generation: GenResult) {
        self.state.buffer_size.extend(generation.buffer_size);
        self.state.gen_lines.extend(generation.gen_lines);
        self.state.gen_free.extend(generation.gen_free);
    }

    fn normalize_path(path: &Path) -> String {
        path.components()
            .collect::<PathBuf>()
            .to_string_lossy()
            .into_owned()
    }

    fn compile_command(&self, file: &str) -> CompileCommand {
        self.compile_commands
            .get(&Self::normalize_path(Path::new(file)))
            .cloned()
            .unwrap_or_else(|| CompileCommand::fallback(file))
    }

    pub fn preprocessor_flags(command: &str) -> Vec<String> {
        let args = shlex::split(command)
            .unwrap_or_else(|| command.split_whitespace().map(str::to_owned).collect());
        let mut result = Vec::new();
        let mut index = 0;
        while index < args.len() {
            let argument = &args[index];
            if matches!(argument.as_str(), "-D" | "-U" | "-include") && index + 1 < args.len() {
                result.push(argument.clone());
                result.push(args[index + 1].clone());
                index += 2;
                continue;
            }
            if (argument.starts_with("-D") || argument.starts_with("-U")) && argument.len() > 2 {
                result.push(argument.clone());
            }
            index += 1;
        }
        result
    }

    fn is_implementation_include(header: &str) -> bool {
        let trimmed = header.trim();
        let name = if trimmed.len() > 2 {
            &trimmed[1..trimmed.len() - 1]
        } else {
            trimmed
        };
        [".c", ".cc", ".cpp", ".cxx", ".c++", ".inl", ".inc"]
            .iter()
            .any(|extension| name.to_lowercase().ends_with(extension))
    }

    fn compiled_headers(&self, source: &str) -> Vec<String> {
        let compiled = self
            .analysis
            .compiled_files
            .iter()
            .find(|file| file.filename == source)
            .or_else(|| {
                let short = Path::new(source).file_name();
                self.analysis
                    .compiled_files
                    .iter()
                    .find(|file| Path::new(&file.filename).file_name() == short)
            });
        compiled
            .map(|file| {
                file.headers
                    .iter()
                    .filter(|header| {
                        let inner = header
                            .get(1..header.len().saturating_sub(1))
                            .unwrap_or(header);
                        !self.default_headers().contains(&inner)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    fn gen_header(&self, source: &str) -> Vec<String> {
        let mut included = self.compiled_headers(source);
        for excluded in &self.exclude_headers {
            if let Some(position) = included.iter().position(|header| header == excluded) {
                included.remove(position);
            }
        }
        included.retain(|header| !Self::is_implementation_include(header));

        let mut lines: Vec<String> = self
            .default_headers()
            .iter()
            .map(|header| format!("#include <{header}>\n"))
            .collect();
        let mut headers = included;
        for header in &self.state.header {
            if !Self::is_implementation_include(header)
                && !self.exclude_headers.contains(header)
                && !headers.contains(header)
            {
                headers.push(header.clone());
            }
        }
        let c_source = source.ends_with(".c");
        for header in headers {
            let include = format!("#include {header}\n");
            if c_source && header.starts_with('"') {
                lines.push(format!(
                    "#ifdef __cplusplus\nextern \"C\" {{\n#endif\n{include}#ifdef __cplusplus\n}}\n#endif\n"
                ));
            } else {
                lines.push(include);
            }
        }
        lines
    }

    fn add_headers(&mut self, headers: Vec<String>) {
        for header in headers {
            if !self.state.header.contains(&header) {
                self.state.header.push(header);
            }
        }
    }

    fn is_file_param(param: &Parameter) -> bool {
        param.param_usage.is_file_path()
            || matches!(param.param_name.as_str(), "filename" | "file" | "filepath")
            || param.param_name.contains("file")
            || param.param_name.contains("File")
    }

    fn is_fd_param(param: &Parameter, info: &GenTypeInfo) -> bool {
        if param.param_usage == ParamUsage::FileDescriptor {
            return true;
        }
        if info.type_name.replace("const ", "").trim() != "int" {
            return false;
        }
        let name = param.param_name.to_lowercase();
        let name = name.trim_start_matches('_');
        matches!(name, "fd" | "fildes" | "filedes") || name.ends_with("fd")
    }

    fn size_source(&self, function: &Function, param_id: usize) -> Option<(&'static str, usize)> {
        if param_id == 0 || Self::is_file_param(&function.params[param_id - 1]) {
            return None;
        }
        match function.params[param_id - 1].gen_list.first()?.gen_type {
            GEN_CSTRING => Some(("dyn_cstring_size", self.state.dyn_cstring_size_idx)),
            GEN_WSTRING => Some(("dyn_wstring_size", self.state.dyn_wstring_size_idx)),
            GEN_CXXSTRING => Some(("dyn_cxxstring_size", self.state.dyn_cxxstring_size_idx)),
            _ => None,
        }
    }

    fn size_param_lines(param_name: &str, param_type: &str, value: &str) -> Vec<String> {
        let param_type = param_type.trim();
        if let Some(base) = param_type.strip_suffix('*') {
            let base = base.trim();
            vec![
                "//GEN_SIZE\n".to_owned(),
                format!("{base} {param_name}_v = ({base}) {value};\n"),
                format!("{param_type} {param_name} = &{param_name}_v;\n"),
            ]
        } else {
            vec![
                "//GEN_SIZE\n".to_owned(),
                format!("{param_type} {param_name} = ({param_type}) {value};\n"),
            ]
        }
    }

    fn gen_strsize_memcpy(
        param_name: &str,
        param_type: &str,
        size_index: usize,
        array_name: &str,
    ) -> GenResult {
        GenResult::lines(Self::size_param_lines(
            param_name,
            param_type,
            &format!("{array_name}[{}]", size_index - 1),
        ))
    }

    fn gen_builtin_memcpy(param_name: &str, info: &GenTypeInfo) -> GenResult {
        let type_name = info.type_name.replace("(anonymous namespace)::", "");
        GenResult {
            gen_lines: vec![
                "//GEN_BUILTIN\n".to_owned(),
                format!("{type_name} {param_name};\n"),
                format!("memcpy(&{param_name}, futag_pos, sizeof({type_name}));\n"),
                format!("futag_pos += sizeof({type_name});\n"),
            ],
            gen_free: Vec::new(),
            buffer_size: vec![format!("sizeof({type_name})")],
        }
    }

    fn gen_cstring_memcpy(param_name: &str, info: &GenTypeInfo, size_index: usize) -> GenResult {
        let reference = if info.local_qualifier.is_empty() {
            param_name.to_owned()
        } else {
            format!("r{param_name}")
        };
        let index = size_index - 1;
        let mut lines = vec![
            "//GEN_CSTRING1\n".to_owned(),
            format!(
                "{} {} = ({}) malloc((dyn_cstring_size[{index}] + 1)* sizeof(char));\n",
                info.base_type_name, reference, info.base_type_name
            ),
            format!("memset({reference}, 0, dyn_cstring_size[{index}] + 1);\n"),
            format!("memcpy({reference}, futag_pos, dyn_cstring_size[{index}]);\n"),
            format!("futag_pos += dyn_cstring_size[{index}];\n"),
        ];
        if !info.local_qualifier.is_empty() {
            lines.push(format!("{} {param_name} = {reference};\n", info.type_name));
        }
        GenResult {
            gen_lines: lines,
            gen_free: vec![
                format!("if ({reference}) {{\n"),
                format!("    free({reference});\n"),
                format!("    {reference} = NULL;\n"),
                "}\n".to_owned(),
            ],
            buffer_size: Vec::new(),
        }
    }

    fn gen_wstring_memcpy(param_name: &str, info: &GenTypeInfo, size_index: usize) -> GenResult {
        let reference = if info.local_qualifier.is_empty() {
            param_name.to_owned()
        } else {
            format!("r{param_name}")
        };
        let index = size_index - 1;
        let mut lines = vec![
            "//GEN_WSTRING\n".to_owned(),
            format!(
                "{} {} = ({}) malloc((dyn_wstring_size[{index}] + 1)* sizeof(wchar_t));\n",
                info.base_type_name, reference, info.base_type_name
            ),
            format!("memset({reference}, 0, (dyn_wstring_size[{index}] + 1)* sizeof(wchar_t));\n"),
            format!(
                "memcpy({reference}, futag_pos, dyn_wstring_size[{index}]* sizeof(wchar_t));\n"
            ),
            format!("futag_pos += dyn_wstring_size[{index}]* sizeof(wchar_t);\n"),
        ];
        if !info.local_qualifier.is_empty() {
            lines.push(format!("{} {param_name} = {reference};\n", info.type_name));
        }
        GenResult {
            gen_lines: lines,
            gen_free: vec![
                format!("if ({reference}) {{\n"),
                format!("    free({reference});\n"),
                format!("    {reference} = NULL;\n"),
                "}\n".to_owned(),
            ],
            buffer_size: Vec::new(),
        }
    }

    fn gen_cxxstring_memcpy(param_name: &str, info: &GenTypeInfo, size_index: usize) -> GenResult {
        GenResult::lines(vec![
            format!(
                "{} {param_name}(futag_pos, dyn_cxxstring_size[{}]); \n",
                info.type_name,
                size_index - 1
            ),
            format!("futag_pos += dyn_cxxstring_size[{}];\n", size_index - 1),
        ])
    }

    fn gen_enum_memcpy(
        record: &EnumRecord,
        param_name: &str,
        info: &GenTypeInfo,
        compiler: &CompileCommand,
    ) -> GenResult {
        let cast = match compiler.compiler {
            CompilerKind::Cc => format!(
                "{} {param_name} = {param_name}_enum_index % {};\n",
                info.type_name,
                record.enum_values.len()
            ),
            CompilerKind::Cxx => format!(
                "{} {param_name} = static_cast<{}>({param_name}_enum_index % {});\n",
                info.type_name,
                info.type_name,
                record.enum_values.len()
            ),
        };
        GenResult {
            gen_lines: vec![
                "//GEN_ENUM\n".to_owned(),
                format!("unsigned int {param_name}_enum_index; \n"),
                format!("memcpy(&{param_name}_enum_index, futag_pos, sizeof(unsigned int));\n"),
                cast,
            ],
            gen_free: Vec::new(),
            buffer_size: vec!["sizeof(unsigned int)".to_owned()],
        }
    }

    fn gen_array(param_name: &str, info: &GenTypeInfo) -> GenResult {
        GenResult {
            gen_lines: vec![
                "//GEN_ARRAY\n".to_owned(),
                format!(
                    "{} {param_name} = ({}) malloc(sizeof({}) * {});\n",
                    info.type_name, info.type_name, info.base_type_name, info.length
                ),
                format!(
                    "memcpy({param_name}, futag_pos, {} * sizeof({}));\n",
                    info.length, info.base_type_name
                ),
                format!(
                    "futag_pos += {} * sizeof({});\n",
                    info.length, info.base_type_name
                ),
            ],
            gen_free: vec![
                format!("if ({param_name}) {{\n"),
                format!("    free( {param_name});\n"),
                format!("    {param_name} = NULL;\n"),
                "}\n".to_owned(),
            ],
            buffer_size: vec![format!("{} * sizeof({})", info.length, info.base_type_name)],
        }
    }

    fn gen_union(param_name: &str, info: &GenTypeInfo) -> GenResult {
        GenResult {
            gen_lines: vec![
                "//GEN_UNION\n".to_owned(),
                format!("{} {param_name};\n", info.type_name),
                format!(
                    "memcpy(&{param_name}, futag_pos, sizeof({}));\n",
                    info.type_name
                ),
                format!("futag_pos += sizeof({});\n", info.type_name),
            ],
            gen_free: Vec::new(),
            buffer_size: vec![format!("sizeof({})", info.type_name)],
        }
    }

    fn gen_qualifier(param_name: &str, previous: &str, info: &GenTypeInfo) -> GenResult {
        GenResult::lines(vec![
            "//GEN_QUALIFIED\n".to_owned(),
            format!("{} {param_name} = {previous};\n", info.type_name),
        ])
    }

    fn gen_pointer(param_name: &str, previous: &str, info: &GenTypeInfo) -> GenResult {
        GenResult::lines(vec![
            "//GEN_POINTER\n".to_owned(),
            format!(
                "{} {param_name} = & {previous};\n",
                info.type_name.replace("(anonymous namespace)::", "")
            ),
        ])
    }

    fn gen_builtin_param(
        &mut self,
        function: &Function,
        param_id: usize,
        info: &GenTypeInfo,
        current_name: &str,
    ) -> (&'static str, String, GenResult) {
        if self.backend == GeneratorBackend::Natch {
            let name = format!("b_{current_name}");
            let generation = self.gen_builtin(&name, info);
            return ("value", name, generation);
        }
        let param = &function.params[param_id];
        if Self::is_fd_param(param, info) {
            let name = format!("fd_{current_name}{}", self.state.file_idx);
            self.state.file_idx += 1;
            let generation = self.gen_file_descriptor(&name, info);
            return ("fd", name, generation);
        }
        let sized = is_size_type(&info.type_name);
        if sized {
            if let Some((array, index)) = self.size_source(function, param_id) {
                let name = format!("sz_{current_name}");
                return (
                    "size",
                    name.clone(),
                    self.gen_strsize(&name, &param.param_type, index, array),
                );
            }
        }

        let name = format!("b_{current_name}");
        let mut generation = self.gen_builtin(&name, info);
        let words = Self::name_words(&param.param_name);
        if sized && words.iter().any(|word| is_index_word(word)) {
            generation.gen_lines.push(format!(
                "{name} = ({})((unsigned long){name} % {SIZE_LIMIT}UL);\n",
                info.type_name
            ));
        } else if sized
            && (param.param_usage == ParamUsage::SizeField || size_name(&param.param_name))
        {
            generation.gen_lines.push(format!(
                "{name} = ({})(1 + ((unsigned long){name} % {SIZE_LIMIT}UL));\n",
                info.type_name
            ));
        }
        ("value", name, generation)
    }

    fn early_exit_free(&self) -> Vec<String> {
        let mut lines = self
            .state
            .gen_free
            .iter()
            .map(|line| format!("    {line}"))
            .collect::<Vec<_>>();
        lines.extend(self.context_exit_lines.iter().cloned());
        lines
    }

    fn gen_input_file(&mut self, param_name: &str, info: &GenTypeInfo) -> GenResult {
        if !matches!(
            self.backend,
            GeneratorBackend::Memcpy | GeneratorBackend::Natch
        ) && info.gen_type == GEN_CSTRING
        {
            return self.gen_input_file_fdp(param_name, info);
        }
        let cleanup = self.early_exit_free();
        self.add_headers(vec!["<unistd.h>".to_owned()]);
        let index = self.state.file_idx - 1;
        let declaration = match info.gen_type {
            GEN_CSTRING => format!(
                "char {param_name}_buf[64];\nsnprintf({param_name}_buf, sizeof({param_name}_buf), \"futag_input_file_%ld_{index}\", (long)getpid());\nconst char* {param_name} = {param_name}_buf;\n"
            ),
            GEN_WSTRING => {
                self.add_headers(vec!["<wchar.h>".to_owned()]);
                format!(
                    "wchar_t {param_name}_buf[64];\nswprintf({param_name}_buf, 64, L\"futag_input_file_%ld_{index}\", (long)getpid());\nconst wchar_t * {param_name} = {param_name}_buf;\n"
                )
            }
            _ => return GenResult::default(),
        };
        let mut lines = vec![
            "//GEN_INPUT_FILE\n".to_owned(),
            declaration,
            format!("FILE * fp_{index} = fopen({param_name},\"w\");\n"),
            format!("if (fp_{index}  == NULL) {{\n"),
        ];
        lines.extend(cleanup);
        lines.extend(vec![
            "    return 0;\n".to_owned(),
            "}\n".to_owned(),
            format!("fwrite(futag_pos, 1, file_size[{index}], fp_{index});\n"),
            format!("fclose(fp_{index});\n"),
            format!("futag_pos += file_size[{index}];\n"),
        ]);
        GenResult::lines(lines)
    }

    fn gen_file_descriptor(&mut self, param_name: &str, info: &GenTypeInfo) -> GenResult {
        if !matches!(
            self.backend,
            GeneratorBackend::Memcpy | GeneratorBackend::Natch
        ) {
            return self.gen_file_descriptor_fdp(param_name, info);
        }
        self.add_headers(vec!["<fcntl.h>".to_owned(), "<unistd.h>".to_owned()]);
        let cleanup = self.early_exit_free();
        let index = self.state.file_idx - 1;
        let current = self.state.file_idx;
        let mut lines = vec![
            "//GEN_FILE_DESCRIPTOR\n".to_owned(),
            format!("char {param_name}_tmp{current}[64];\n"),
            format!("snprintf({param_name}_tmp{current}, 64, \"futag_input_file_%ld_{index}\", (long)getpid());\n"),
            format!("FILE * fp_{index} = fopen({param_name}_tmp{current},\"w\");\n"),
            format!("if (fp_{index}  == NULL) {{\n"),
        ];
        lines.extend(cleanup);
        lines.extend(vec![
            "    return 0;\n".to_owned(),
            "}\n".to_owned(),
            format!("fwrite(futag_pos, 1, file_size[{index}], fp_{index});\n"),
            format!("fclose(fp_{index});\n"),
            format!("futag_pos += file_size[{index}];\n"),
            format!(
                "{} {param_name}= open({param_name}_tmp{current}, O_RDWR);\n",
                info.type_name
            ),
        ]);
        GenResult {
            gen_lines: lines,
            gen_free: vec![
                format!("close({param_name});\n"),
                format!("remove({param_name}_tmp{current});\n"),
            ],
            buffer_size: Vec::new(),
        }
    }

    fn gen_dynamic_sizes(&self) -> Vec<String> {
        let kinds = [
            ("dyn_cstring_size", self.state.dyn_cstring_size_idx, "1"),
            (
                "dyn_wstring_size",
                self.state.dyn_wstring_size_idx,
                "sizeof(wchar_t)",
            ),
            ("dyn_cxxstring_size", self.state.dyn_cxxstring_size_idx, "1"),
            ("file_size", self.state.file_idx, "1"),
        ];
        let items: Vec<(&str, usize, &str)> = kinds
            .iter()
            .flat_map(|(name, count, unit)| (0..*count).map(move |index| (*name, index, *unit)))
            .collect();
        if items.is_empty() {
            return Vec::new();
        }
        let fixed = if self.state.buffer_size.is_empty() {
            "0".to_owned()
        } else {
            self.state.buffer_size.join(" + ")
        };
        let reserve = 2 * (items.len() - 1);
        let mut lines = vec![
            "    // Sizes of strings and files: 2 bytes each from the end of the\n".to_owned(),
            "    // data, except the last, which takes the rest.\n".to_owned(),
            format!("    size_t futag_fixed = {fixed};\n"),
            format!("    if (Fuzz_Size < futag_fixed + {reserve}) return 0;\n"),
            format!("    size_t futag_rem = Fuzz_Size - futag_fixed - {reserve};\n"),
        ];
        if reserve > 0 {
            lines.push(format!(
                "    const uint8_t * futag_len = Fuzz_Data + Fuzz_Size - {reserve};\n"
            ));
        }
        for (name, count, _) in kinds {
            if count > 0 {
                lines.push(format!("    size_t {name}[{count}];\n"));
            }
        }
        for (position, (name, index, unit)) in items.iter().enumerate() {
            let target = format!("{name}[{index}]");
            if position < items.len() - 1 {
                lines.push(format!(
                    "    {target} = ((size_t) (futag_len[{}] | (futag_len[{}] << 8)) % (futag_rem + 1)) / {unit};\n",
                    2 * position,
                    2 * position + 1
                ));
                lines.push(format!("    futag_rem -= {target} * {unit};\n"));
            } else {
                lines.push(format!("    {target} = futag_rem / {unit};\n"));
            }
        }
        lines
    }

    fn name_words(name: &str) -> Vec<String> {
        let mut words = Vec::new();
        for part in name.split('_') {
            let characters: Vec<char> = part.chars().collect();
            let mut index = 0;
            while index < characters.len() {
                let character = characters[index];
                if character.is_ascii_uppercase() {
                    let start = index;
                    index += 1;
                    if characters
                        .get(index)
                        .is_some_and(|next| next.is_ascii_lowercase() || next.is_ascii_digit())
                    {
                        while characters
                            .get(index)
                            .is_some_and(|next| next.is_ascii_lowercase() || next.is_ascii_digit())
                        {
                            index += 1;
                        }
                    } else {
                        while characters.get(index).is_some_and(char::is_ascii_uppercase) {
                            index += 1;
                        }
                        if characters.get(index).is_some_and(char::is_ascii_lowercase)
                            && index > start + 1
                        {
                            index -= 1;
                        }
                    }
                    words.push(
                        characters[start..index]
                            .iter()
                            .collect::<String>()
                            .to_lowercase(),
                    );
                } else if character.is_ascii_lowercase() || character.is_ascii_digit() {
                    let start = index;
                    index += 1;
                    while characters
                        .get(index)
                        .is_some_and(|next| next.is_ascii_lowercase() || next.is_ascii_digit())
                    {
                        index += 1;
                    }
                    words.push(
                        characters[start..index]
                            .iter()
                            .collect::<String>()
                            .to_lowercase(),
                    );
                } else {
                    index += 1;
                }
            }
        }
        words
            .into_iter()
            .filter_map(|word| {
                let word = word.trim_end_matches(|character: char| character.is_ascii_digit());
                (!word.is_empty()).then(|| word.to_owned())
            })
            .collect()
    }

    fn is_release_name(name: &str) -> bool {
        const RELEASE_WORDS: &[&str] = &[
            "free", "destroy", "release", "delete", "unref", "dispose", "cleanup", "put", "decref",
        ];
        Self::name_words(name)
            .iter()
            .any(|word| RELEASE_WORDS.contains(&word.as_str()))
    }

    fn is_creator_name(name: &str) -> bool {
        const CREATOR_WORDS: &[&str] = &["new", "create", "clone", "dup", "alloc"];
        Self::name_words(name)
            .iter()
            .any(|word| CREATOR_WORDS.contains(&word.as_str()))
    }

    fn is_format_param(function: &Function, param_id: usize) -> bool {
        if function.is_variadic && param_id + 1 == function.params.len() {
            return true;
        }
        Self::name_words(&function.params[param_id].param_name)
            .last()
            .is_some_and(|word| matches!(word.as_str(), "fmt" | "format"))
    }

    fn find_enum(&self, info: &GenTypeInfo) -> Option<usize> {
        let name = info.type_name.split(' ').nth(1).unwrap_or(&info.type_name);
        if let Some(index) = self
            .analysis
            .enums
            .iter()
            .position(|record| record.qname == name)
        {
            return Some(index);
        }
        let typedef = self
            .analysis
            .typedefs
            .iter()
            .find(|typedef| typedef.name == info.type_name)?;
        self.analysis
            .enums
            .iter()
            .position(|record| record.hash == typedef.type_source_hash)
    }

    fn norm_type(type_name: &str) -> String {
        type_name.replace("const ", "").replace(' ', "")
    }

    fn releaser_by_signature(&mut self, init_name: &str) -> Option<Release> {
        if let Some(cached) = self.sig_releasers.get(init_name) {
            return cached.clone();
        }
        let mut found = None;
        if let Some(init) = self
            .analysis
            .functions
            .iter()
            .find(|function| function.name == init_name)
        {
            let return_type = Self::norm_type(init.return_type.type_name());
            let typed: Vec<&str> = self
                .analysis
                .functions
                .iter()
                .filter(|function| {
                    function.params.len() == 1
                        && function.storage_class < 2
                        && Self::norm_type(&function.params[0].param_type) == return_type
                })
                .map(|function| function.name.as_str())
                .collect();
            let mut cut = init_name.rfind('_');
            while let Some(position) = cut.filter(|position| *position > 0) {
                let stem = &init_name[..=position];
                let candidates: BTreeSet<&str> = typed
                    .iter()
                    .copied()
                    .filter(|name| {
                        name.starts_with(stem) && Self::is_release_name(&name[stem.len()..])
                    })
                    .collect();
                if candidates.len() == 1 {
                    found = Some(Release {
                        name: candidates.first().unwrap().to_string(),
                    });
                }
                if !candidates.is_empty() {
                    break;
                }
                cut = init_name[..position].rfind('_');
            }
        }
        self.sig_releasers
            .insert(init_name.to_owned(), found.clone());
        found
    }

    fn creator_by_name(function: &Function, names: &HashMap<String, usize>) -> Option<usize> {
        const CREATOR_WORDS: &[&str] = &["new", "create", "clone", "dup", "alloc"];
        let word_sets: HashMap<&str, HashSet<String>> = names
            .keys()
            .map(|name| {
                (
                    name.as_str(),
                    Self::name_words(name)
                        .into_iter()
                        .filter(|word| !CREATOR_WORDS.contains(&word.as_str()))
                        .collect(),
                )
            })
            .collect();
        let common: HashSet<String> = word_sets
            .values()
            .next()
            .map(|first| {
                word_sets
                    .values()
                    .skip(1)
                    .fold(first.clone(), |common, words| {
                        common.intersection(words).cloned().collect()
                    })
            })
            .unwrap_or_default();
        let target: HashSet<String> = Self::name_words(&function.name).into_iter().collect();
        let fits: HashMap<&str, HashSet<String>> = word_sets
            .iter()
            .filter_map(|(name, words)| {
                let distinctive: HashSet<String> = words.difference(&common).cloned().collect();
                (!distinctive.is_empty() && distinctive.is_subset(&target))
                    .then_some((*name, distinctive))
            })
            .collect();
        let best = fits.values().map(HashSet::len).max()?;
        let top: Vec<&str> = fits
            .iter()
            .filter(|(_, words)| words.len() == best)
            .map(|(name, _)| *name)
            .collect();
        if top.len() == 1 {
            names.get(top[0]).copied()
        } else {
            None
        }
    }

    fn index_call_sites(&mut self) {
        let mut index: HashMap<String, HashSet<String>> = HashMap::new();
        for function in &self.analysis.functions {
            for context in &function.contexts {
                if let Some(caller) = context.get("caller_func_hash").and_then(Value::as_str) {
                    index
                        .entry(caller.to_owned())
                        .or_default()
                        .insert(function.name.clone());
                }
            }
        }
        self.calls_by_caller = Some(index);
    }

    fn choose_creator(
        &mut self,
        function: &Function,
        param_type: &str,
    ) -> (Option<usize>, &'static str) {
        let wanted = Self::norm_type(param_type);
        let mut names: HashMap<String, usize> = HashMap::new();
        for (index, candidate) in self.analysis.functions.iter().enumerate() {
            if candidate.params.is_empty()
                && candidate.storage_class < 2
                && candidate.return_type.type_name().trim().ends_with('*')
                && Self::norm_type(candidate.return_type.type_name()) == wanted
                && Self::is_creator_name(&candidate.name)
            {
                names.entry(candidate.name.clone()).or_insert(index);
            }
        }
        if names.is_empty() {
            return (None, "no_creator");
        }
        if names.len() > 1 {
            if let Some(index) = Self::creator_by_name(function, &names) {
                return (Some(index), "by_name");
            }
        }
        if self.calls_by_caller.is_none() {
            self.index_call_sites();
        }
        let callers: HashSet<&str> = function
            .contexts
            .iter()
            .filter_map(|context| context.get("caller_func_hash").and_then(Value::as_str))
            .collect();
        let index = self.calls_by_caller.as_ref().unwrap();
        let scores: HashMap<&str, usize> = names
            .keys()
            .map(|name| {
                let score = callers
                    .iter()
                    .filter(|caller| {
                        index
                            .get(**caller)
                            .is_some_and(|calls| calls.contains(name))
                    })
                    .count();
                (name.as_str(), score)
            })
            .collect();
        let best = scores.values().copied().max().unwrap_or(0);
        if best > 0 {
            let top: BTreeSet<&str> = scores
                .iter()
                .filter(|(_, score)| **score == best)
                .map(|(name, _)| *name)
                .collect();
            if top.len() == 1 {
                return (names.get(*top.first().unwrap()).copied(), "by_call_sites");
            }
            return (None, "ambiguous");
        }
        if names.len() == 1 {
            return (names.values().next().copied(), "by_type");
        }
        (None, "ambiguous")
    }

    fn returns_fresh_object(function: &Function) -> bool {
        !function.params.iter().any(|param| {
            param.gen_list.first().is_some_and(|info| {
                matches!(info.gen_type, GEN_INCOMPLETE | GEN_STRUCT | GEN_CLASS)
            })
        })
    }

    fn target_result_release(&mut self, function: &Function) -> Option<String> {
        if !self.internal_contexts
            || matches!(
                function.func_type,
                FUNC_CXXMETHOD | FUNC_CONSTRUCTOR | FUNC_DEFAULT_CONSTRUCTOR
            )
        {
            return None;
        }
        let return_type = function.return_type.type_name().trim();
        if !return_type.ends_with('*') || return_type.starts_with("const") {
            return None;
        }
        if !Self::is_creator_name(&function.name) && !Self::returns_fresh_object(function) {
            return None;
        }
        self.releaser_by_signature(&function.name)
            .map(|release| release.name)
    }

    fn gen_object_from_creator(
        &mut self,
        function_index: usize,
        param_id: usize,
        current_name: &str,
    ) -> ObjectGeneration {
        let function = self.analysis.functions[function_index].clone();
        let param = &function.params[param_id];
        if !param.param_type.trim().ends_with('*') {
            return ObjectGeneration::ByValue;
        }
        let (creator, how) = self.choose_creator(&function, &param.param_type);
        let Some(creator_index) = creator else {
            *self.object_stats.entry(how.to_owned()).or_default() += 1;
            self.state.curr_func_log.push_str(&format!(
                "- No creator for {}: {how}\n",
                function.params[param_id].param_type
            ));
            return ObjectGeneration::Skip;
        };
        let creator_name = self.analysis.functions[creator_index].name.clone();
        let Some(release) = self.releaser_by_signature(&creator_name) else {
            *self
                .object_stats
                .entry("no_release".to_owned())
                .or_default() += 1;
            self.state
                .curr_func_log
                .push_str(&format!("- No release for {creator_name}\n"));
            return ObjectGeneration::Skip;
        };
        *self.object_stats.entry(how.to_owned()).or_default() += 1;
        let creator = &self.analysis.functions[creator_index];
        self.add_headers(self.compiled_headers(&creator.location.fullpath));
        let creator = &self.analysis.functions[creator_index];
        let mut lines = vec![
            format!(
                "{} {current_name} = {}();\n",
                creator.return_type.type_name(),
                creator.qname
            ),
            format!("if ({current_name} == NULL) {{\n"),
        ];
        lines.extend(self.early_exit_free());
        lines.extend(["    return 0;\n".to_owned(), "}\n".to_owned()]);

        let transferred = param_id >= 1
            && Self::name_words(&function.name).iter().any(|word| {
                matches!(
                    word.as_str(),
                    "add" | "put" | "insert" | "append" | "push" | "attach"
                )
            });
        let gen_free = if release.name == function.name {
            Vec::new()
        } else if transferred {
            *self
                .object_stats
                .entry("transferred".to_owned())
                .or_default() += 1;
            Vec::new()
        } else {
            vec![format!("{}({current_name});\n", release.name)]
        };
        ObjectGeneration::Generated(GenResult {
            gen_lines: lines,
            gen_free,
            buffer_size: Vec::new(),
        })
    }

    fn search_return_types(
        &self,
        param_gen_list: &[GenTypeInfo],
        current: &Function,
    ) -> Vec<(usize, Vec<GenTypeInfo>)> {
        let compiler = self.compile_command(&current.location.fullpath).compiler;
        let mut result = Vec::new();
        for (index, function) in self.analysis.functions.iter().enumerate() {
            if function.qname == current.qname {
                continue;
            }
            if function.gen_return_type.is_empty()
                || function.gen_return_type[0].type_name != param_gen_list[0].type_name
                || !function.is_simple
            {
                continue;
            }
            if (compiler != CompilerKind::Cxx && function.storage_class == SC_STATIC)
                || (compiler == CompilerKind::Cxx && matches!(function.access_type, 1 | 2))
            {
                continue;
            }
            let return_length = function.gen_return_type.len();
            let param_length = param_gen_list.len();
            let mut position = 0;
            while position < return_length.min(param_length)
                && function.gen_return_type[position].type_name
                    == param_gen_list[position].type_name
            {
                position += 1;
            }
            let matched = position;
            let mut gen_list = Vec::new();
            while position < return_length {
                let mut info = function.gen_return_type[position].clone();
                if info.gen_type == GEN_POINTER {
                    info.gen_type_name = "_VAR_ADDRESS".to_owned();
                }
                gen_list.push(info);
                position += 1;
            }
            gen_list.extend_from_slice(&param_gen_list[matched..]);
            result.push((index, gen_list));
        }
        result
    }

    fn gen_var_function(&mut self, param_name: &str, function_index: usize) -> GenResult {
        let function = self.analysis.functions[function_index].clone();
        let mut result = GenResult::default();
        if !self.gen_anonymous && function.qname.contains("(anonymous namespace)") {
            self.state.gen_this_function = false;
            return result;
        }
        let mut param_list = Vec::new();
        for (param_id, argument) in function.params.iter().enumerate() {
            let mut current_name = if argument.gen_list.len() > 1 {
                format!("_{}_{}", self.state.var_function_idx, argument.param_name)
            } else {
                format!("{}_{}", self.state.var_function_idx, argument.param_name)
            };
            let mut previous_name = current_name.clone();
            for info in &argument.gen_list {
                match info.gen_type {
                    GEN_BUILTIN => {
                        let (kind, name, generation) =
                            self.gen_builtin_param(&function, param_id, info, &current_name);
                        current_name = name;
                        result.append(generation);
                        if kind != "value" {
                            break;
                        }
                    }
                    GEN_CSTRING | GEN_REFSTRING | GEN_WSTRING | GEN_CXXSTRING => {
                        let is_file = Self::is_file_param(argument) && argument.gen_list.len() == 1;
                        if is_file {
                            current_name = format!("f_{current_name}{}", self.state.file_idx);
                            self.state.file_idx += 1;
                            let generation = self.gen_input_file(&current_name, info);
                            result.append(generation);
                        } else {
                            match info.gen_type {
                                GEN_CSTRING | GEN_REFSTRING => {
                                    current_name = format!(
                                        "str_{current_name}{}",
                                        self.state.dyn_cstring_size_idx
                                    );
                                    self.state.dyn_cstring_size_idx += 1;
                                    let generation = self.gen_cstring(
                                        &current_name,
                                        info,
                                        self.state.dyn_cstring_size_idx,
                                    );
                                    result.append(generation);
                                }
                                GEN_WSTRING => {
                                    current_name = format!(
                                        "str_{current_name}{}",
                                        self.state.dyn_wstring_size_idx
                                    );
                                    self.state.dyn_wstring_size_idx += 1;
                                    let generation = self.gen_wstring(
                                        &current_name,
                                        info,
                                        self.state.dyn_wstring_size_idx,
                                    );
                                    result.append(generation);
                                }
                                GEN_CXXSTRING => {
                                    current_name = format!(
                                        "str_{current_name}{}",
                                        self.state.dyn_cxxstring_size_idx
                                    );
                                    self.state.dyn_cxxstring_size_idx += 1;
                                    let generation = self.gen_cxxstring(
                                        &current_name,
                                        info,
                                        self.state.dyn_cxxstring_size_idx,
                                    );
                                    result.append(generation);
                                }
                                _ => unreachable!(),
                            }
                        }
                    }
                    GEN_ENUM => {
                        current_name = format!("e_{current_name}");
                        if let Some(enum_index) = self.find_enum(info) {
                            let compiler = self.compile_command(&function.location.fullpath);
                            result.append(self.gen_enum(
                                &self.analysis.enums[enum_index],
                                &current_name,
                                info,
                                &compiler,
                            ));
                        } else {
                            self.state.curr_func_log.push_str(&format!(
                                "- Can not generate for enum: {}\n",
                                info.type_name
                            ));
                            self.state.gen_this_function = false;
                        }
                    }
                    GEN_ARRAY => {
                        current_name = format!("a_{current_name}");
                        result.append(Self::gen_array(&current_name, info));
                    }
                    GEN_VOID => {
                        current_name = format!("a_{current_name}");
                        self.state.curr_func_log.push_str(&format!(
                            "- Can not generate for object of void type: {}\n",
                            info.type_name
                        ));
                        self.state.gen_this_function = false;
                    }
                    GEN_QUALIFIER => {
                        current_name = format!("q_{current_name}");
                        result.append(Self::gen_qualifier(&current_name, &previous_name, info));
                    }
                    GEN_POINTER => {
                        current_name = format!("p_{current_name}");
                        result.append(Self::gen_pointer(&current_name, &previous_name, info));
                    }
                    _ => {}
                }
                previous_name = current_name.clone();
            }
            param_list.push(current_name);
        }

        if matches!(
            function.func_type,
            FUNC_CXXMETHOD | FUNC_CONSTRUCTOR | FUNC_DEFAULT_CONSTRUCTOR
        ) {
            let parent = self
                .analysis
                .records
                .iter()
                .find(|record| record.hash == function.parent_hash)
                .cloned();
            let Some(parent) = parent else {
                self.state.gen_this_function = false;
                return result;
            };
            let class_name = parent.qname;
            if matches!(
                function.func_type,
                FUNC_CONSTRUCTOR | FUNC_DEFAULT_CONSTRUCTOR
            ) {
                result.gen_lines.push(format!(
                    "    //declare the RECORD and call constructor\n    {}{}({});\n",
                    class_name.replace("::(anonymous namespace)", ""),
                    param_name,
                    param_list.join(",")
                ));
            } else {
                let has_default = self.analysis.functions.iter().any(|candidate| {
                    candidate.parent_hash == function.parent_hash
                        && candidate.func_type == FUNC_DEFAULT_CONSTRUCTOR
                });
                if !has_default {
                    self.state.gen_this_function = false;
                }
                result.gen_lines.push(format!(
                    "    //declare the RECORD first\n    {} {};\n    //METHOD CALL\n    {}.{}({});\n",
                    class_name.replace("::(anonymous namespace)", ""),
                    param_name,
                    param_name,
                    function.name,
                    param_list.join(",")
                ));
            }
        } else {
            result.gen_lines.push(format!(
                "//GEN_VAR_FUNCTION\n    {} {} = {}({});\n",
                function.return_type.type_name(),
                param_name,
                function.qname,
                param_list.join(",")
            ));
        }
        result
    }

    fn gen_class(&mut self, param_name: &str, class: &Record) -> Vec<GenResult> {
        let constructors: Vec<usize> = self
            .analysis
            .functions
            .iter()
            .enumerate()
            .filter(|(_, function)| {
                function.parent_hash == class.hash
                    && function.is_simple
                    && function.func_type == FUNC_DEFAULT_CONSTRUCTOR
            })
            .map(|(index, _)| index)
            .collect();
        constructors
            .into_iter()
            .map(|index| self.gen_var_function(param_name, index))
            .collect()
    }

    fn gen_struct(
        &mut self,
        name: &str,
        record: &Record,
        info: &GenTypeInfo,
        current_function: &Function,
    ) -> GenResult {
        let record = record.clone();
        let mut result = GenResult::lines(vec![format!("{} {name};\n", info.type_name)]);
        for (field_id, field) in record.fields.iter().enumerate() {
            let mut current_name = field.field_name.clone();
            let mut previous_name = current_name.clone();
            for field_info in &field.gen_list {
                match field_info.gen_type {
                    GEN_BUILTIN => {
                        let follows_string = field_id > 0
                            && record.fields[field_id - 1].gen_list.first().is_some_and(
                                |previous| {
                                    matches!(
                                        previous.gen_type,
                                        GEN_CSTRING | GEN_WSTRING | GEN_CXXSTRING
                                    )
                                },
                            );
                        if follows_string && is_size_type(&field_info.type_name) {
                            let previous = record.fields[field_id - 1].gen_list[0].gen_type;
                            let (index, array) = match previous {
                                GEN_CSTRING => {
                                    (self.state.dyn_cstring_size_idx, "dyn_cstring_size")
                                }
                                GEN_WSTRING => {
                                    (self.state.dyn_wstring_size_idx, "dyn_wstring_size")
                                }
                                _ => (self.state.dyn_cxxstring_size_idx, "dyn_cxxstring_size"),
                            };
                            current_name = format!("sz_{current_name}");
                            result.append(self.gen_strsize(
                                &current_name,
                                &field_info.type_name,
                                index,
                                array,
                            ));
                            break;
                        }
                        current_name = format!("b_{current_name}");
                        result.append(self.gen_builtin(&current_name, field_info));
                    }
                    GEN_CSTRING | GEN_REFSTRING => {
                        current_name = format!("strc_{current_name}");
                        self.state.dyn_cstring_size_idx += 1;
                        result.append(self.gen_cstring(
                            &current_name,
                            field_info,
                            self.state.dyn_cstring_size_idx,
                        ));
                    }
                    GEN_WSTRING => {
                        current_name = format!("strc_{current_name}");
                        self.state.dyn_wstring_size_idx += 1;
                        result.append(self.gen_wstring(
                            &current_name,
                            field_info,
                            self.state.dyn_wstring_size_idx,
                        ));
                    }
                    GEN_CXXSTRING => {
                        current_name = format!("strcxx_{current_name}");
                        self.state.dyn_cxxstring_size_idx += 1;
                        result.append(self.gen_cxxstring(
                            &current_name,
                            field_info,
                            self.state.dyn_cxxstring_size_idx,
                        ));
                    }
                    GEN_ENUM => {
                        current_name = format!("e_{current_name}");
                        if let Some(enum_index) = self.find_enum(field_info) {
                            let compiler =
                                self.compile_command(&current_function.location.fullpath);
                            result.append(self.gen_enum(
                                &self.analysis.enums[enum_index],
                                &current_name,
                                field_info,
                                &compiler,
                            ));
                        } else {
                            self.state.curr_func_log.push_str(&format!(
                                "- Can not generate for object: {}\n",
                                field_info.type_name
                            ));
                            self.state.gen_this_function = false;
                        }
                    }
                    GEN_ARRAY => {
                        current_name = format!("a_{current_name}");
                        result.append(Self::gen_array(&current_name, field_info));
                    }
                    GEN_QUALIFIER => {
                        current_name = format!("q_{current_name}");
                        result.append(Self::gen_qualifier(
                            &current_name,
                            &previous_name,
                            field_info,
                        ));
                    }
                    GEN_POINTER => {
                        current_name = format!("p_{current_name}");
                        result.append(Self::gen_pointer(&current_name, &previous_name, field_info));
                    }
                    _ => {}
                }
                previous_name = current_name.clone();
            }
            result
                .gen_lines
                .push(format!("{name}.{} = {current_name};\n", field.field_name));
        }
        result
    }

    fn next_wrapper_path(&self, function: &Function, anonymous: bool) -> Option<PathBuf> {
        let filename = if anonymous {
            format!("anonymous_{}", function.name.replace(':', "_"))
        } else {
            function.qname.replace(':', "_")
        };
        if filename.len() > 250 {
            return None;
        }
        let directory = self.tmp_output_path.join(&filename);
        let mut index = 1;
        loop {
            let dir_name = if anonymous {
                format!("{filename}{index}")
            } else {
                format!("{filename}{}{index}", self.delimiter)
            };
            let target_dir = directory.join(&dir_name);
            if !target_dir.exists() {
                let file_name = if anonymous {
                    format!("{filename}{index}.cpp")
                } else {
                    format!("{filename}{}{index}.cpp", self.delimiter)
                };
                return Some(target_dir.join(file_name));
            }
            index += 1;
            if index > self.max_wrappers {
                return None;
            }
        }
    }

    fn write_log(&self, function: &Function, anonymous: bool) -> Result<()> {
        let (filename, directory) = if anonymous {
            (
                function.name.clone(),
                self.tmp_output_path.join("anonymous").join(&function.name),
            )
        } else {
            (
                function.qname.clone(),
                self.tmp_output_path.join(&function.qname),
            )
        };
        if filename.len() > 250 {
            return Ok(());
        }
        let mut index = 1;
        loop {
            let target_dir = directory.join(format!("{filename}{index}"));
            if !target_dir.exists() {
                fs::create_dir_all(&target_dir)?;
                let path = target_dir.join(format!("{filename}{index}.log"));
                fs::write(
                    path,
                    format!(
                        "Log for function: {}\n{}",
                        function.qname, self.state.curr_func_log
                    ),
                )?;
                return Ok(());
            }
            index += 1;
            if index > self.max_wrappers {
                return Ok(());
            }
        }
    }

    fn gen_with_producers(
        &mut self,
        function_index: usize,
        param_id: usize,
        anonymous: bool,
        name: &str,
        producers: &[(usize, Vec<GenTypeInfo>)],
    ) -> Result<()> {
        let saved = self.state.clone();
        for (producer, _) in producers {
            self.state.var_function_idx += 1;
            self.state.gen_lines.push("\n".to_owned());
            self.state.param_list.push(name.to_owned());
            let generation = self.gen_var_function(name, *producer);
            let source = self.analysis.functions[function_index]
                .location
                .fullpath
                .clone();
            self.add_headers(self.compiled_headers(&source));
            self.append_gen(generation);
            let _ = self.gen_target_function(function_index, param_id + 1, anonymous)?;
            self.state = saved.clone();
        }
        Ok(())
    }

    fn gen_target_function(
        &mut self,
        function_index: usize,
        param_id: usize,
        anonymous: bool,
    ) -> Result<bool> {
        let function = self.analysis.functions[function_index].clone();
        let mut malloc_free = vec!["unsigned char *", "char *"];
        if anonymous {
            malloc_free.push("wchar_t *");
        }

        if param_id == function.params.len() {
            if !self.gen_anonymous && function.qname.contains("(anonymous namespace)") {
                self.state.curr_func_log = "This function is in anonymous namespace!".to_owned();
                self.state.gen_this_function = false;
            }
            let parent = if matches!(
                function.func_type,
                FUNC_CXXMETHOD | FUNC_CONSTRUCTOR | FUNC_DEFAULT_CONSTRUCTOR
            ) {
                let parent = self
                    .analysis
                    .records
                    .iter()
                    .find(|record| record.hash == function.parent_hash)
                    .cloned();
                if parent.is_none() {
                    self.state.gen_this_function = false;
                }
                parent
            } else {
                None
            };

            let no_input = self.state.buffer_size.is_empty()
                && self.state.dyn_cstring_size_idx == 0
                && self.state.dyn_cxxstring_size_idx == 0
                && self.state.dyn_wstring_size_idx == 0
                && self.state.file_idx == 0;
            if no_input || !self.state.gen_this_function {
                self.write_log(&function, self.gen_anonymous)?;
                return Ok(false);
            }

            if matches!(function.func_type, FUNC_CXXMETHOD)
                && !self.analysis.functions.iter().any(|candidate| {
                    candidate.parent_hash == function.parent_hash
                        && candidate.func_type == FUNC_DEFAULT_CONSTRUCTOR
                })
            {
                return Ok(false);
            }

            let Some(path) = self.next_wrapper_path(&function, anonymous) else {
                return Ok(false);
            };
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }

            let mut output = if anonymous {
                let source = fs::read_to_string(&function.location.fullpath)?;
                format!("//{}\n{source}", function.hash)
            } else {
                format!("//{}\n", function.hash)
            };
            for line in self.gen_header(&function.location.fullpath) {
                if anonymous {
                    output.push_str(&format!("// {line}"));
                } else {
                    output.push_str(&line);
                }
            }
            output.push('\n');
            output.push_str(match self.target_type {
                TargetType::LibFuzzer => LIBFUZZER_PREFIX,
                TargetType::AflPlusPlus => AFLPLUSPLUS_PREFIX,
            });

            if self.backend == GeneratorBackend::Natch {
                output.push_str("    size_t Fuzz_Size_remain = Fuzz_Size;;\n");
            } else if anonymous {
                let mut check = format!(
                    "{}*sizeof(wchar_t) + {}*sizeof(char) + {} + {}",
                    self.state.dyn_wstring_size_idx,
                    self.state.dyn_cxxstring_size_idx,
                    self.state.dyn_cstring_size_idx,
                    self.state.file_idx
                );
                if !self.state.buffer_size.is_empty() {
                    check.push_str(" + ");
                    check.push_str(&self.state.buffer_size.join(" + "));
                }
                output.push_str(&format!("    if (Fuzz_Size < {check}) return 0;\n"));
            } else {
                let mut checks = Vec::new();
                if self.state.dyn_wstring_size_idx > 0 {
                    checks.push(format!(
                        "{} * sizeof(wchar_t)",
                        self.state.dyn_wstring_size_idx
                    ));
                }
                if self.state.dyn_cstring_size_idx > 0 {
                    checks.push(format!(
                        "{} * sizeof(char)",
                        self.state.dyn_cstring_size_idx
                    ));
                }
                if self.state.file_idx > 0 {
                    checks.push(self.state.file_idx.to_string());
                }
                let check = if self.state.buffer_size.is_empty() {
                    checks.join("+")
                } else if checks.is_empty() {
                    self.state.buffer_size.join(" + ")
                } else {
                    format!(
                        "{} + {}",
                        checks.join("+"),
                        self.state.buffer_size.join(" + ")
                    )
                };
                output.push_str(&format!("    if (Fuzz_Size < {check}) return 0;\n"));
            }
            if self.backend != GeneratorBackend::Natch {
                for line in self.gen_dynamic_sizes() {
                    output.push_str(&line);
                }
            }
            output.push_str("    uint8_t * futag_pos = Fuzz_Data;\n");
            if !matches!(
                self.backend,
                GeneratorBackend::Memcpy | GeneratorBackend::Natch
            ) {
                output.push_str("    FuzzedDataProvider provider(Fuzz_Data, Fuzz_Size);\n");
            }
            for line in &self.state.gen_lines {
                output.push_str("    ");
                output.push_str(line);
            }
            if anonymous {
                output.push_str(&format!("    //{}", function.qname));
            }

            if matches!(
                function.func_type,
                FUNC_CXXMETHOD | FUNC_CONSTRUCTOR | FUNC_DEFAULT_CONSTRUCTOR
            ) {
                let class_name = parent.unwrap().qname;
                if matches!(
                    function.func_type,
                    FUNC_CONSTRUCTOR | FUNC_DEFAULT_CONSTRUCTOR
                ) {
                    output.push_str(&format!(
                        "    //declare the RECORD and call constructor\n    {} futag_target(",
                        class_name.replace("::(anonymous namespace)", "")
                    ));
                } else {
                    output.push_str("    //declare the RECORD first\n");
                    if anonymous {
                        output.push_str(&format!(
                            "    {} futag_target;\n",
                            class_name.replace("::(anonymous namespace)", "")
                        ));
                    } else {
                        output.push_str(&format!("    {class_name} futag_target;\n"));
                    }
                    output.push_str(&format!(
                        "    //METHOD CALL\n    futag_target.{}(",
                        function.name
                    ));
                }
            } else {
                output.push_str("    //FUNCTION_CALL\n");
                let result_release = self.target_result_release(&function);
                if malloc_free.contains(&function.return_type.type_name())
                    || result_release.is_some()
                {
                    output.push_str(&format!(
                        "    {} futag_target = {}(",
                        function.return_type.type_name(),
                        function.qname
                    ));
                } else if anonymous {
                    output.push_str(&format!(
                        "    {}(",
                        function.qname.replace("::(anonymous namespace)", "")
                    ));
                } else {
                    output.push_str(&format!("    {}(", function.qname));
                }
            }
            output.push_str(
                &self
                    .state
                    .param_list
                    .iter()
                    .map(|param| format!("{param} "))
                    .collect::<Vec<_>>()
                    .join(","),
            );
            output.push_str(");\n");

            if malloc_free.contains(&function.return_type.type_name()) {
                output.push_str(
                    "    if(futag_target){\n        free(futag_target);\n        futag_target = NULL;\n    }\n",
                );
            } else if let Some(release) = self.target_result_release(&function) {
                output.push_str(&format!("    if (futag_target) {release}(futag_target);\n"));
            }
            output.push_str("    //FREE\n");
            for line in &self.state.gen_free {
                output.push_str("    ");
                output.push_str(line);
            }
            output.push_str(match self.target_type {
                TargetType::LibFuzzer => LIBFUZZER_SUFFIX,
                TargetType::AflPlusPlus => AFLPLUSPLUS_SUFFIX,
            });
            fs::write(path, output)?;
            return Ok(true);
        }

        let current_param = function.params[param_id].clone();
        let mut current_name = if current_param.gen_list.len() > 1 {
            format!("_{}", current_param.param_name)
        } else {
            current_param.param_name.clone()
        };
        let mut generate = true;
        if current_param.gen_list.is_empty() {
            self.state.gen_this_function = false;
            return Ok(false);
        }

        if matches!(
            current_param.gen_list[0].gen_type,
            GEN_BUILTIN
                | GEN_CSTRING
                | GEN_WSTRING
                | GEN_REFSTRING
                | GEN_CXXSTRING
                | GEN_ENUM
                | GEN_ARRAY
                | GEN_UNION
                | GEN_INPUT_FILE
                | GEN_OUTPUT_FILE
                | GEN_QUALIFIER
                | GEN_POINTER
        ) {
            for info in &current_param.gen_list {
                let previous_name = current_name.clone();
                match info.gen_type {
                    GEN_BUILTIN => {
                        let (kind, name, generation) =
                            self.gen_builtin_param(&function, param_id, info, &current_name);
                        current_name = name;
                        self.append_gen(generation);
                        if kind != "value" {
                            break;
                        }
                    }
                    GEN_CFILE => {
                        current_name = format!("fc_{current_name}");
                        self.state.file_idx += 1;
                        let generation = self.gen_input_file(&current_name, info);
                        self.append_gen(generation);
                    }
                    GEN_CSTRING | GEN_REFSTRING | GEN_WSTRING => {
                        if info.gen_type == GEN_CSTRING
                            && Self::is_format_param(&function, param_id)
                        {
                            current_name = format!("fmt_{current_name}");
                            self.append_gen(GenResult::lines(vec![format!(
                                "const char * {current_name} = \"\";\n"
                            )]));
                        } else if Self::is_file_param(&current_param)
                            && current_param.gen_list.len() == 1
                        {
                            current_name = format!("f_{current_name}");
                            self.state.file_idx += 1;
                            let generation = self.gen_input_file(&current_name, info);
                            self.append_gen(generation);
                        } else {
                            current_name = format!("str_{current_name}");
                            match info.gen_type {
                                GEN_CSTRING | GEN_REFSTRING => {
                                    self.state.dyn_cstring_size_idx += 1;
                                    let generation = self.gen_cstring(
                                        &current_name,
                                        info,
                                        self.state.dyn_cstring_size_idx,
                                    );
                                    self.append_gen(generation);
                                }
                                GEN_WSTRING => {
                                    self.state.dyn_wstring_size_idx += 1;
                                    let generation = self.gen_wstring(
                                        &current_name,
                                        info,
                                        self.state.dyn_wstring_size_idx,
                                    );
                                    self.append_gen(generation);
                                }
                                _ => unreachable!(),
                            }
                        }
                    }
                    GEN_CXXSTRING => {
                        current_name = format!("str_{current_name}");
                        self.state.dyn_cxxstring_size_idx += 1;
                        let generation = self.gen_cxxstring(
                            &current_name,
                            info,
                            self.state.dyn_cxxstring_size_idx,
                        );
                        self.append_gen(generation);
                    }
                    GEN_ENUM => {
                        current_name = format!("e_{current_name}");
                        if let Some(enum_index) = self.find_enum(info) {
                            let compiler = self.compile_command(&function.location.fullpath);
                            let generation = self.gen_enum(
                                &self.analysis.enums[enum_index],
                                &current_name,
                                info,
                                &compiler,
                            );
                            self.append_gen(generation);
                        } else {
                            self.state.curr_func_log.push_str(&format!(
                                "- Can not generate for enum: {}\n",
                                info.type_name
                            ));
                            generate = false;
                        }
                    }
                    GEN_UNION => {
                        current_name = format!("u_{current_name}");
                        self.append_gen(Self::gen_union(&current_name, info));
                    }
                    GEN_ARRAY => {
                        current_name = format!("a_{current_name}");
                        self.append_gen(Self::gen_array(&current_name, info));
                    }
                    GEN_QUALIFIER => {
                        current_name = format!("q_{current_name}");
                        self.append_gen(Self::gen_qualifier(&current_name, &previous_name, info));
                    }
                    GEN_POINTER => {
                        current_name = format!("p_{current_name}");
                        self.append_gen(Self::gen_pointer(&current_name, &previous_name, info));
                    }
                    _ => {}
                }
            }
            if !generate {
                self.state.gen_this_function = false;
            }
            self.state.gen_lines.push("\n".to_owned());
            self.state.param_list.push(current_name);
            return self.gen_target_function(function_index, param_id + 1, anonymous);
        }

        if self.internal_contexts
            && matches!(
                current_param.gen_list[0].gen_type,
                GEN_INCOMPLETE | GEN_STRUCT | GEN_CLASS
            )
        {
            match self.gen_object_from_creator(
                function_index,
                param_id,
                &format!("o_{current_name}"),
            ) {
                ObjectGeneration::Skip => {
                    self.state.gen_this_function = false;
                    self.state.param_list.push(format!("o_{current_name}"));
                    let _ = self.gen_target_function(function_index, param_id + 1, anonymous)?;
                    return Ok(false);
                }
                ObjectGeneration::Generated(generation) => {
                    self.append_gen(generation);
                    self.state.gen_lines.push("\n".to_owned());
                    self.state.param_list.push(format!("o_{current_name}"));
                    return self.gen_target_function(function_index, param_id + 1, anonymous);
                }
                ObjectGeneration::ByValue => {}
            }
        }

        match current_param.gen_list[0].gen_type {
            GEN_STRUCT => {
                current_name = format!("s_{current_name}");
                let producers = self.search_return_types(&current_param.gen_list, &function);
                if producers.is_empty() {
                    let typedef = self
                        .analysis
                        .typedefs
                        .iter()
                        .find(|typedef| {
                            typedef.underlying_type == current_param.gen_list[0].type_name
                        })
                        .cloned();
                    if let Some(typedef) = typedef {
                        let typedef_gen = vec![GenTypeInfo {
                            base_type_name: typedef.underlying_type,
                            gen_type: GEN_STRUCT,
                            gen_type_name: "_STRUCT".to_owned(),
                            length: 0,
                            local_qualifier: String::new(),
                            type_name: typedef.name,
                        }];
                        let typedef_producers = self.search_return_types(&typedef_gen, &function);
                        if !typedef_producers.is_empty() {
                            self.gen_with_producers(
                                function_index,
                                param_id,
                                anonymous,
                                &current_name,
                                &typedef_producers,
                            )?;
                        } else {
                            let record = self
                                .analysis
                                .records
                                .iter()
                                .find(|record| {
                                    let mut words = current_param.gen_list[0].type_name.split(' ');
                                    let name = words.nth(1);
                                    name.is_some_and(|name| {
                                        record.kind.unwrap_or(record.record_type) == STRUCT_RECORD
                                            && record.name == name
                                            && record.is_simple
                                    })
                                })
                                .cloned();
                            if let Some(record) = record {
                                let generation = self.gen_struct(
                                    &current_name,
                                    &record,
                                    &current_param.gen_list[0],
                                    &function,
                                );
                                self.append_gen(generation);
                            } else {
                                self.state.curr_func_log.push_str(&format!(
                                    "- Could not generate for object: {}. Could not find function call to generate this struct!\n",
                                    current_param.gen_list[0].type_name
                                ));
                            }
                        }
                        generate = false;
                    } else {
                        self.state.curr_func_log.push_str(&format!(
                            "- Could not generate for object: {}. Could not create function call to generate this struct, and the definition of struct not found!\n",
                            current_param.gen_list[0].type_name
                        ));
                        generate = false;
                    }
                } else {
                    self.gen_with_producers(
                        function_index,
                        param_id,
                        anonymous,
                        &current_name,
                        &producers,
                    )?;
                }
            }
            GEN_CLASS => {
                current_name = format!("c_{current_name}");
                let producers = self.search_return_types(&current_param.gen_list, &function);
                if producers.is_empty() {
                    let class = self
                        .analysis
                        .records
                        .iter()
                        .find(|record| {
                            record.kind.unwrap_or(record.record_type) == CLASS_RECORD
                                && record.name == current_param.gen_list[0].type_name
                        })
                        .cloned();
                    if let Some(class) = class {
                        let generations = self.gen_class(&current_name, &class);
                        let saved = self.state.clone();
                        for generation in generations {
                            self.append_gen(generation);
                            self.state.gen_lines.push("\n".to_owned());
                            self.state.param_list.push(current_name.clone());
                            self.state.var_function_idx += 1;
                            let _ =
                                self.gen_target_function(function_index, param_id + 1, anonymous)?;
                            self.state = saved.clone();
                        }
                    } else {
                        self.state.curr_func_log.push_str(&format!(
                            "- Could not generate for object: {}. Could not find function call to generate this class!\n",
                            current_param.gen_list[0].type_name
                        ));
                        generate = false;
                    }
                } else {
                    self.gen_with_producers(
                        function_index,
                        param_id,
                        anonymous,
                        &current_name,
                        &producers,
                    )?;
                }
            }
            GEN_INCOMPLETE | GEN_VOID | GEN_FUNCTION | GEN_UNKNOWN => {
                self.state.curr_func_log.push_str(&format!(
                    "- Can not generate for object: {}\n",
                    current_param.gen_list[0].type_name
                ));
                generate = false;
            }
            _ => {}
        }

        if !generate {
            self.state.gen_this_function = false;
        }
        self.state.gen_lines.push("\n".to_owned());
        self.state.param_list.push(current_name);
        self.gen_target_function(function_index, param_id + 1, anonymous)
    }

    pub fn gen_targets(&mut self, options: GenerationOptions) -> Result<ResultReport> {
        let function_list = match options.from_list {
            Some(path) => match fs::File::open(&path)
                .map_err(Error::from)
                .and_then(|file| serde_json::from_reader(file).map_err(Error::from))
            {
                Ok(list) => list,
                Err(error) => {
                    eprintln!(
                        "Error loading function list from {}: {error}",
                        path.display()
                    );
                    Vec::new()
                }
            },
            None => Vec::new(),
        };
        self.gen_anonymous = options.anonymous;
        self.max_wrappers = options.max_wrappers;
        self.internal_contexts = options.internal_contexts;
        self.object_stats.clear();
        self.calls_by_caller = None;
        let mut report = ResultReport::default();
        let mut function_count = 0;

        for function_index in 0..self.analysis.functions.len() {
            let function = self.analysis.functions[function_index].clone();
            if !function_list.is_empty() && !function_list.contains(&function.name) {
                continue;
            }
            function_count += 1;
            if function_count > options.max_functions {
                break;
            }
            if function.access_type == AS_NONE
                && function.fuzz_it
                && function.storage_class < 2
                && function.parent_hash.is_empty()
            {
                report.c_generated_functions.push(function.name.clone());
                self.state.reset();
                let anonymous = function.qname.contains("(anonymous");
                let _ = self.gen_target_function(function_index, 0, anonymous)?;
            }
            if function.access_type == AS_PUBLIC
                && function.fuzz_it
                && matches!(
                    function.func_type,
                    FUNC_CXXMETHOD
                        | FUNC_CONSTRUCTOR
                        | FUNC_DEFAULT_CONSTRUCTOR
                        | FUNC_GLOBAL
                        | FUNC_STATIC
                )
                && !function.qname.contains("::operator")
            {
                report
                    .cplusplus_usual_class_methods
                    .push(function.qname.clone());
                self.state.reset();
                let anonymous = function.qname.contains("(anonymous");
                let _ = self.gen_target_function(function_index, 0, anonymous)?;
            }
            if matches!(function.access_type, AS_NONE | AS_PUBLIC)
                && function.fuzz_it
                && matches!(
                    function.func_type,
                    FUNC_CXXMETHOD | FUNC_GLOBAL | FUNC_STATIC
                )
                && function.storage_class == SC_STATIC
            {
                self.state.reset();
                if !function.qname.contains("(anonymous namespace)")
                    && !function.qname.contains("::operator")
                {
                    report
                        .cplusplus_static_class_methods
                        .push(function.qname.clone());
                }
                if function.qname.contains("(anonymous") {
                    let _ = self.gen_target_function(function_index, 0, true)?;
                }
            }
            if function.func_type == FUNC_UNKNOW_RECORD && function.storage_class == 2 {
                report.c_unknown_functions.push(function.qname.clone());
            }
        }
        if options.internal_contexts {
            report.object_stats = Some(self.object_stats.clone());
        }
        let file = fs::File::create(self.build_path.join("result-report.json"))?;
        serde_json::to_writer(file, &report)?;
        Ok(report)
    }
}

fn absolute(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

fn clean_output_dirs(root: &Path, names: &[&str]) -> Result<()> {
    let root = root.canonicalize()?;
    for name in names {
        let path = root.join(name);
        if !path.exists() {
            continue;
        }
        let path = path.canonicalize()?;
        if path == root || !path.starts_with(&root) {
            eprintln!(
                "Output path {} is outside {}, not cleaned",
                path.display(),
                root.display()
            );
            continue;
        }
        fs::remove_dir_all(path)?;
    }
    Ok(())
}

fn load_compile_commands(build_path: &Path) -> Result<HashMap<String, CompileCommand>> {
    #[derive(Deserialize)]
    struct Entry {
        file: String,
        #[serde(default)]
        command: String,
        #[serde(default)]
        directory: String,
    }

    let path = build_path.join("compile_commands.json");
    if !path.exists() {
        return Ok(HashMap::new());
    }
    let entries: Vec<Entry> = serde_json::from_reader(fs::File::open(path)?)?;
    let mut result = HashMap::new();
    for entry in entries {
        let normalized = Generator::normalize_path(Path::new(&entry.file));
        let compiler = if entry.file.split('.').next_back() == Some("c") {
            CompilerKind::Cc
        } else {
            CompilerKind::Cxx
        };
        result.entry(normalized).or_insert(CompileCommand {
            compiler,
            command: entry.command,
            file: entry.file,
            location: entry.directory,
        });
    }
    Ok(result)
}

fn is_size_type(type_name: &str) -> bool {
    matches!(
        type_name,
        "size_t"
            | "unsigned char"
            | "char"
            | "int"
            | "unsigned"
            | "unsigned int"
            | "short"
            | "unsigned short"
            | "short int"
            | "unsigned short int"
    )
}

fn size_name(name: &str) -> bool {
    static SIZE_NAME: OnceLock<Regex> = OnceLock::new();
    SIZE_NAME
        .get_or_init(|| Regex::new(r"(?i)(size|len|bytes|block)").unwrap())
        .is_match(name)
}

fn is_index_word(word: &str) -> bool {
    matches!(
        word,
        "idx" | "index" | "offset" | "depth" | "count" | "slots" | "capacity" | "nmemb"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_vocabulary_handles_camel_case_and_word_boundaries() {
        for name in [
            "json_object_put",
            "g_object_unref",
            "xmlFreeDoc",
            "archive_read_free",
        ] {
            assert!(Generator::is_release_name(name), "{name}");
        }
        for name in ["archive_write_close", "output_buffer", "freeze_all"] {
            assert!(!Generator::is_release_name(name), "{name}");
        }
        for name in ["archive_entry_new2", "xmlNewDoc"] {
            assert!(Generator::is_creator_name(name), "{name}");
        }
        assert!(!Generator::is_creator_name("strdup"));
    }

    #[test]
    fn preprocessor_flags_keep_order_and_shell_quoting() {
        let command = "clang -DHAVE_CONFIG_H -D NAME=1 -I/x -O3 -UNDEBUG -DMSG=\"a b\" -include cfg.h -fPIC -c f.c -o f.o";
        assert_eq!(
            Generator::preprocessor_flags(command),
            [
                "-DHAVE_CONFIG_H",
                "-D",
                "NAME=1",
                "-UNDEBUG",
                "-DMSG=a b",
                "-include",
                "cfg.h"
            ]
        );
        assert_eq!(Generator::preprocessor_flags("cc -DA \"-DB"), ["-DA"]);
    }

    #[test]
    fn size_out_parameter_uses_a_local_value() {
        let lines = Generator::size_param_lines("sz_dst_len", "size_t *", "dyn_cstring_size[1]");
        assert_eq!(
            lines,
            [
                "//GEN_SIZE\n",
                "size_t sz_dst_len_v = (size_t) dyn_cstring_size[1];\n",
                "size_t * sz_dst_len = &sz_dst_len_v;\n"
            ]
        );
    }
}
