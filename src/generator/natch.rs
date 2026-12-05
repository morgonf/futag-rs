use super::{GenerationOptions, Generator, GeneratorBackend, GeneratorConfig, ResultReport};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct NatchTargetFunction {
    pub name: String,
    pub args: Vec<String>,
}

pub struct NatchGenerator {
    pub generator: Generator,
    pub natch_json_file: PathBuf,
    pub natch_corpus_path: PathBuf,
    pub target_functions: Vec<NatchTargetFunction>,
}

impl NatchGenerator {
    pub fn new(mut config: GeneratorConfig, natch_json: impl AsRef<Path>) -> Result<Self> {
        let natch_json = natch_json.as_ref();
        if !natch_json.exists() {
            return Err(Error::InvalidPath(
                "-- [Futag]: Incorrect path to JSON file from Natch.".to_owned(),
            ));
        }
        config.backend = GeneratorBackend::Natch;
        let generator = Generator::new(config)?;
        let natch_corpus_path = generator.output_path.join("Natch_corpus");
        fs::create_dir_all(&natch_corpus_path)?;
        Ok(Self {
            generator,
            natch_json_file: absolute(natch_json)?,
            natch_corpus_path,
            target_functions: Vec::new(),
        })
    }

    pub fn parse_values(&mut self) -> Result<()> {
        let values: Vec<Value> = serde_json::from_reader(fs::File::open(&self.natch_json_file)?)?;
        if values.is_empty() {
            return Err(Error::Generation(
                "-- [Futag] Error: Could not parse JSON file!".to_owned(),
            ));
        }
        let mut seen = HashSet::new();
        let mut targets = Vec::new();
        for function in values {
            let name = function
                .get("Function name")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    Error::InvalidConfig("Natch entry has no Function name".to_owned())
                })?;
            let first = seen.insert(name.to_owned());
            if first {
                fs::create_dir_all(self.natch_corpus_path.join(name))?;
            }
            let mut index = 0usize;
            while self
                .natch_corpus_path
                .join(name)
                .join(format!("blob{index}"))
                .exists()
            {
                index += 1;
            }
            let blob = self
                .natch_corpus_path
                .join(name)
                .join(format!("blob{index}"));
            let mut file = fs::File::create(blob)?;
            let mut argument_types = Vec::new();
            for argument in function
                .get("Arguments")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    Error::InvalidConfig(format!("Natch entry {name} has no Arguments"))
                })?
            {
                let kind = argument
                    .get("Type")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        Error::InvalidConfig(format!("Natch argument of {name} has no Type"))
                    })?;
                argument_types.push(kind.to_owned());
                let value = argument.get("Value").ok_or_else(|| {
                    Error::InvalidConfig(format!("Natch argument of {name} has no Value"))
                })?;
                if matches!(
                    kind,
                    "char *"
                        | "const char *"
                        | "unsigned char *"
                        | "const unsigned char *"
                        | "const char *&"
                ) {
                    let text = value.as_str().ok_or_else(|| {
                        Error::InvalidConfig(format!(
                            "Natch string argument of {name} is not a string"
                        ))
                    })?;
                    file.write_all(&(text.len() as u32).to_be_bytes())?;
                    file.write_all(text.as_bytes())?;
                } else {
                    let number = match value {
                        Value::Number(value) => value.as_u64().ok_or_else(|| {
                            Error::InvalidConfig(format!(
                                "Natch numeric argument of {name} is invalid"
                            ))
                        })?,
                        Value::String(value) => value.parse::<u64>().map_err(|_| {
                            Error::InvalidConfig(format!(
                                "Natch numeric argument of {name} is invalid"
                            ))
                        })?,
                        _ => {
                            return Err(Error::InvalidConfig(format!(
                                "Natch numeric argument of {name} is invalid"
                            )))
                        }
                    };
                    file.write_all(&number.to_be_bytes())?;
                }
            }
            if first {
                targets.push(NatchTargetFunction {
                    name: name.to_owned(),
                    args: argument_types,
                });
            }
        }
        self.target_functions = targets;
        Ok(())
    }

    pub fn gen_targets(&mut self, anonymous: bool, max_wrappers: usize) -> Result<ResultReport> {
        if self.target_functions.is_empty() {
            self.parse_values()?;
        }
        let list = self.generator.build_path.join(".natch-functions.txt");
        let names = self
            .target_functions
            .iter()
            .map(|function| function.name.clone())
            .collect::<Vec<_>>();
        serde_json::to_writer(fs::File::create(&list)?, &names)?;
        self.generator.gen_targets(GenerationOptions {
            anonymous,
            from_list: Some(list),
            max_wrappers,
            max_functions: 10000,
            internal_contexts: false,
        })
    }

    pub fn gen_targets_from_callstack(&mut self, qname: &str) -> Result<bool> {
        let Some(index) = self
            .generator
            .analysis
            .functions
            .iter()
            .position(|function| function.qname == qname)
        else {
            return Err(Error::Generation(format!(
                "Function \"{qname}\" not found in library!"
            )));
        };
        self.generator.state.reset();
        let anonymous = self.generator.analysis.functions[index]
            .qname
            .contains("(anonymous");
        self.generator.gen_target_function(index, 0, anonymous)
    }
}

fn absolute(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}
