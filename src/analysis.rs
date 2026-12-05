use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Analysis {
    #[serde(default)]
    pub functions: Vec<Function>,
    #[serde(default)]
    pub enums: Vec<EnumRecord>,
    #[serde(default)]
    pub records: Vec<Record>,
    #[serde(default)]
    pub typedefs: Vec<Typedef>,
    #[serde(default)]
    pub compiled_files: Vec<CompiledFile>,
}

impl Analysis {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.exists() {
            return Err(Error::analysis_path(path.to_path_buf()));
        }
        let file = File::open(path)?;
        let mut analysis: Self = serde_json::from_reader(BufReader::new(file))?;
        analysis.propagate_param_usage();
        Ok(analysis)
    }

    pub fn propagate_param_usage(&mut self) -> UsageStats {
        let by_hash: HashMap<String, usize> = self
            .functions
            .iter()
            .enumerate()
            .map(|(index, function)| (function.hash.clone(), index))
            .collect();
        let mut stats = UsageStats::default();
        let mut counted_missing_callers = false;

        loop {
            let mut updates = Vec::new();
            let mut scheduled = HashSet::new();

            for callee in &self.functions {
                for context in &callee.contexts {
                    let Some(caller_index) = context
                        .get("caller_func_hash")
                        .and_then(Value::as_str)
                        .and_then(|hash| by_hash.get(hash).copied())
                    else {
                        if !counted_missing_callers {
                            stats.contexts_without_caller += 1;
                        }
                        continue;
                    };
                    let Some(arguments) = context.get("args_desc").and_then(Value::as_array) else {
                        continue;
                    };

                    for argument in arguments {
                        if argument.get("futag_type").and_then(Value::as_str) != Some("DECL_REF") {
                            continue;
                        }
                        let Some(index) = argument.get("idx").and_then(Value::as_u64) else {
                            continue;
                        };
                        let Ok(index) = usize::try_from(index) else {
                            continue;
                        };
                        let Some(usage) = callee.params.get(index).map(|param| param.param_usage)
                        else {
                            continue;
                        };
                        if !usage.is_file_path() {
                            continue;
                        }
                        let Some(name) = argument.get("literal_value").and_then(Value::as_str)
                        else {
                            continue;
                        };
                        let Some(param_index) = self.functions[caller_index]
                            .params
                            .iter()
                            .position(|param| param.param_name == name)
                        else {
                            continue;
                        };
                        let param = &self.functions[caller_index].params[param_index];
                        if !param.param_usage.is_file_path()
                            && scheduled.insert((caller_index, param_index))
                        {
                            updates.push((caller_index, param_index, usage));
                        }
                    }
                }
            }

            counted_missing_callers = true;
            if updates.is_empty() {
                break;
            }
            for (function, param, usage) in updates {
                self.functions[function].params[param].param_usage = usage;
                stats.propagated += 1;
            }
        }

        stats
    }

    pub fn simple_functions(&self) -> impl Iterator<Item = &Function> {
        self.functions.iter().filter(|function| function.is_simple)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UsageStats {
    pub propagated: usize,
    pub contexts_without_caller: usize,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Function {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub qname: String,
    #[serde(default)]
    pub hash: String,
    #[serde(default)]
    pub is_simple: bool,
    #[serde(default)]
    pub func_type: u8,
    #[serde(default)]
    pub access_type: u8,
    #[serde(default)]
    pub storage_class: u8,
    #[serde(default)]
    pub parent_hash: String,
    #[serde(default)]
    pub return_type: ReturnType,
    #[serde(default)]
    pub gen_return_type: Vec<GenTypeInfo>,
    #[serde(default)]
    pub params: Vec<Parameter>,
    #[serde(default)]
    pub fuzz_it: bool,
    #[serde(default)]
    pub contexts: Vec<Value>,
    #[serde(default)]
    pub location: Location,
    #[serde(default)]
    pub is_variadic: bool,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(untagged)]
pub enum ReturnType {
    Name(String),
    Info(TypeName),
    #[default]
    Missing,
}

impl ReturnType {
    pub fn type_name(&self) -> &str {
        match self {
            Self::Name(name) => name,
            Self::Info(info) => &info.type_name,
            Self::Missing => "",
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct TypeName {
    #[serde(default)]
    pub type_name: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Parameter {
    #[serde(default)]
    pub param_name: String,
    #[serde(default)]
    pub param_type: String,
    #[serde(default)]
    pub param_usage: ParamUsage,
    #[serde(default)]
    pub gen_list: Vec<GenTypeInfo>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ParamUsage {
    FilePathRead,
    FilePathRw,
    FilePathWrite,
    FilePath,
    FileDescriptor,
    SizeField,
    #[serde(rename = "C_STRING")]
    CString,
    #[default]
    Unknown,
}

impl ParamUsage {
    pub fn is_file_path(self) -> bool {
        matches!(
            self,
            Self::FilePathRead | Self::FilePathRw | Self::FilePathWrite | Self::FilePath
        )
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct GenTypeInfo {
    #[serde(default)]
    pub gen_type: u8,
    #[serde(default)]
    pub gen_type_name: String,
    #[serde(default)]
    pub type_name: String,
    #[serde(default)]
    pub base_type_name: String,
    #[serde(default)]
    pub local_qualifier: String,
    #[serde(default)]
    pub length: u64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Location {
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub line: String,
    #[serde(default)]
    pub directory: String,
    #[serde(default)]
    pub fullpath: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct EnumRecord {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub qname: String,
    #[serde(default)]
    pub hash: String,
    #[serde(default)]
    pub access_type: u8,
    #[serde(default)]
    pub enum_values: Vec<EnumValue>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct EnumValue {
    #[serde(default)]
    pub field_name: String,
    #[serde(default)]
    pub value: Value,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Record {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub qname: String,
    #[serde(default)]
    pub hash: String,
    #[serde(default = "default_true")]
    pub is_simple: bool,
    #[serde(default)]
    pub record_type: u8,
    #[serde(default, rename = "type")]
    pub kind: Option<u8>,
    #[serde(default)]
    pub access_type: u8,
    #[serde(default)]
    pub parent_hash: String,
    #[serde(default)]
    pub fields: Vec<Field>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Field {
    #[serde(default)]
    pub field_name: String,
    #[serde(default)]
    pub field_type: String,
    #[serde(default)]
    pub gen_list: Vec<GenTypeInfo>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Typedef {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub qname: String,
    #[serde(default)]
    pub type_name: String,
    #[serde(default)]
    pub underlying_type: String,
    #[serde(default)]
    pub type_source_hash: String,
    #[serde(default)]
    pub is_builtin: bool,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct CompiledFile {
    #[serde(default)]
    pub filename: String,
    #[serde(default)]
    pub headers: Vec<String>,
    #[serde(default)]
    pub include_paths: Vec<String>,
    #[serde(default)]
    pub compiler_opts: CompilerOptions,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(untagged)]
pub enum CompilerOptions {
    String(String),
    List(Vec<String>),
    #[default]
    Missing,
}

impl CompilerOptions {
    pub fn as_vec(&self) -> Vec<&str> {
        match self {
            Self::String(options) => options.split(' ').collect(),
            Self::List(options) => options.iter().map(String::as_str).collect(),
            Self::Missing => Vec::new(),
        }
    }
}

fn default_true() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_both_return_type_and_compiler_option_representations() {
        let analysis: Analysis = serde_json::from_str(
            r#"{
                "functions": [
                    {"name":"a","qname":"a","hash":"1","return_type":"void"},
                    {"name":"b","qname":"b","hash":"2","return_type":{"type_name":"int"}}
                ],
                "compiled_files": [
                    {"filename":"a.c","compiler_opts":"-I/src -DHAVE_CONFIG_H"},
                    {"filename":"b.cpp","compiler_opts":["-I/src","-std=c++17"]}
                ]
            }"#,
        )
        .unwrap();

        assert_eq!(analysis.functions[0].return_type.type_name(), "void");
        assert_eq!(analysis.functions[1].return_type.type_name(), "int");
        assert_eq!(
            analysis.compiled_files[0].compiler_opts.as_vec(),
            ["-I/src", "-DHAVE_CONFIG_H"]
        );
        assert_eq!(
            analysis.compiled_files[1].compiler_opts.as_vec(),
            ["-I/src", "-std=c++17"]
        );
    }

    #[test]
    fn propagates_only_file_usage_through_call_chains() {
        let mut analysis: Analysis = serde_json::from_str(
            r#"{"functions":[
                {"name":"inner","hash":"1","params":[
                    {"param_name":"path","param_usage":"FILE_PATH_READ"},
                    {"param_name":"n","param_usage":"UNKNOWN"}
                ],"contexts":[{"caller_func_hash":"2","args_desc":[
                    {"idx":0,"futag_type":"DECL_REF","literal_value":"fname"},
                    {"idx":1,"futag_type":"CONST_VAL","literal_value":0}
                ]}]},
                {"name":"mid","hash":"2","params":[{"param_name":"fname","param_usage":"C_STRING"}],
                 "contexts":[{"caller_func_hash":"3","args_desc":[
                    {"idx":0,"futag_type":"DECL_REF","literal_value":"name"}
                 ]}]},
                {"name":"top","hash":"3","params":[{"param_name":"name","param_usage":"UNKNOWN"}]}
            ]}"#,
        )
        .unwrap();

        let stats = analysis.propagate_param_usage();
        assert_eq!(stats.propagated, 2);
        assert_eq!(stats.contexts_without_caller, 0);
        assert_eq!(
            analysis.functions[1].params[0].param_usage,
            ParamUsage::FilePathRead
        );
        assert_eq!(
            analysis.functions[2].params[0].param_usage,
            ParamUsage::FilePathRead
        );
    }

    #[test]
    fn counts_contexts_from_old_analysis_once() {
        let mut analysis: Analysis = serde_json::from_str(
            r#"{"functions":[{"name":"inner","hash":"1","params":[
                {"param_name":"path","param_usage":"FILE_PATH"}
            ],"contexts":[{"args_desc":[
                {"idx":0,"futag_type":"DECL_REF","literal_value":"path"}
            ]}]}]}"#,
        )
        .unwrap();
        let stats = analysis.propagate_param_usage();
        assert_eq!(
            stats,
            UsageStats {
                propagated: 0,
                contexts_without_caller: 1
            }
        );
    }
}
