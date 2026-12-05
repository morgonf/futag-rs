use super::Generator;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct CallstackLocation {
    pub file: String,
    pub line: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct CallstackFrame {
    pub function_name: String,
    pub location: CallstackLocation,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct CallstackTarget {
    pub name: String,
    pub qname: String,
    pub location: CallstackLocation,
    pub callstack: Vec<Vec<CallstackFrame>>,
}

impl CallstackTarget {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let value: Value = serde_json::from_reader(fs::File::open(path)?)?;
        let qname = value
            .get("function_qualified_name")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                Error::InvalidConfig("Callstack has no function_qualified_name".to_owned())
            })?;
        let location = value
            .get("location")
            .and_then(Value::as_str)
            .map(parse_location)
            .ok_or_else(|| Error::InvalidConfig("Callstack has no location".to_owned()))?;
        let mut callstack = Vec::new();
        for stack in value
            .get("callstack")
            .and_then(Value::as_array)
            .ok_or_else(|| Error::InvalidConfig("Callstack has no callstack".to_owned()))?
        {
            let mut frames = Vec::new();
            for frame in stack.as_array().into_iter().flatten() {
                let function_name = frame
                    .get("function_name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        Error::InvalidConfig("Callstack frame has no function_name".to_owned())
                    })?;
                let frame_location = frame
                    .get("location")
                    .and_then(Value::as_str)
                    .map(parse_location)
                    .ok_or_else(|| {
                        Error::InvalidConfig("Callstack frame has no location".to_owned())
                    })?;
                frames.push(CallstackFrame {
                    function_name: function_name.to_owned(),
                    location: frame_location,
                });
            }
            callstack.push(frames);
        }
        Ok(Self {
            name: qname.rsplit("::").next().unwrap_or(qname).to_owned(),
            qname: qname.to_owned(),
            location,
            callstack,
        })
    }
}

impl Generator {
    pub fn configure_callstack(&mut self, anonymous: bool, max_wrappers: usize) {
        self.gen_anonymous = anonymous;
        self.max_wrappers = max_wrappers;
    }

    pub fn has_generated_targets(&self) -> bool {
        contains_cpp(&self.tmp_output_path)
    }

    pub fn gen_targets_from_callstack(&mut self, qname: &str) -> Result<bool> {
        let Some(index) = self
            .analysis
            .functions
            .iter()
            .position(|function| function.qname == qname)
        else {
            return Err(Error::Generation(format!(
                "Function \"{qname}\" not found in library!"
            )));
        };
        self.state.reset();
        let anonymous = self.analysis.functions[index].qname.contains("(anonymous");
        self.gen_anonymous = anonymous;
        self.gen_target_function(index, 0, anonymous)
    }
}

fn contains_cpp(root: &Path) -> bool {
    if !root.exists() {
        return false;
    }
    fs::read_dir(root).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            let path = entry.path();
            if path.is_dir() {
                contains_cpp(&path)
            } else {
                path.extension().is_some_and(|extension| extension == "cpp")
            }
        })
    })
}

fn parse_location(location: &str) -> CallstackLocation {
    let (path, line) = location.rsplit_once(':').unwrap_or((location, ""));
    CallstackLocation {
        file: Path::new(path)
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
        line: line.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn location_parser_keeps_only_file_and_line() {
        assert_eq!(
            parse_location("/src/C:/example.c:42"),
            CallstackLocation {
                file: "example.c".to_owned(),
                line: "42".to_owned(),
            }
        );
    }
}
