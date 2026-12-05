use crate::analysis::Function;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};

use super::Generator;

mod engine;
pub use engine::{ContextGenerationOptions, ContextReport, ContextStats};

pub const ARG_INIT_VARREF: u8 = 0;
pub const ARG_INIT_CONST: u8 = 1;
pub const ARG_INIT_FUNCCALL: u8 = 2;
pub const ARG_INIT_UNKNOWN: u8 = 3;
pub const ARG_INIT_VARADDR: u8 = 5;

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ContextArgument {
    #[serde(default)]
    pub init_type: u8,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub var_type: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ContextCall {
    #[serde(default)]
    pub args: Vec<ContextArgument>,
    #[serde(default, rename = "cfg_block_ID")]
    pub cfg_block_id: Value,
    #[serde(default)]
    pub col: Value,
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub line: Value,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub qname: String,
    #[serde(default)]
    pub str_stmt: String,
    #[serde(default)]
    pub guard: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ConsumerContext {
    #[serde(default)]
    pub cfg_blocks: Vec<Value>,
    #[serde(default)]
    pub init_calls: BTreeMap<String, ContextCall>,
    #[serde(default)]
    pub modifying_calls: Vec<ContextCall>,
}

#[derive(Debug, Clone)]
pub struct ContextItem {
    pub var: String,
    pub call: ContextCall,
}

impl ConsumerContext {
    pub fn ordered_calls(&self) -> Vec<ContextItem> {
        let mut block_rank = HashMap::new();
        for (index, block) in self.cfg_blocks.iter().enumerate() {
            block_rank.entry(number(block)).or_insert(index);
        }

        let mut items = self
            .init_calls
            .iter()
            .map(|(var, call)| ContextItem {
                var: var.clone(),
                call: call.clone(),
            })
            .chain(self.modifying_calls.iter().map(|call| ContextItem {
                var: String::new(),
                call: call.clone(),
            }))
            .filter(|item| block_rank.contains_key(&number(&item.call.cfg_block_id)))
            .collect::<Vec<_>>();

        let init_positions = items
            .iter()
            .filter(|item| !item.var.is_empty())
            .map(position)
            .collect::<HashSet<_>>();
        items.retain(|item| !item.var.is_empty() || !init_positions.contains(&position(item)));
        items.sort_by_key(|item| {
            (
                block_rank[&number(&item.call.cfg_block_id)],
                item.call.file.clone(),
                number(&item.call.line),
                number(&item.call.col),
                usize::from(item.var.is_empty()),
            )
        });

        let defined = items
            .iter()
            .filter(|item| !item.var.is_empty())
            .map(|item| item.var.clone())
            .collect::<HashSet<_>>();
        let mut emitted = HashSet::new();
        let mut ordered = Vec::with_capacity(items.len());
        let mut pending = items;
        while !pending.is_empty() {
            let pick = pending
                .iter()
                .position(|item| dependencies(item, &defined).is_subset(&emitted))
                .unwrap_or(0);
            let item = pending.remove(pick);
            if !item.var.is_empty() {
                emitted.insert(item.var.clone());
            }
            ordered.push(item);
        }
        ordered
    }

    pub fn file(&self) -> &str {
        self.init_calls
            .values()
            .chain(&self.modifying_calls)
            .find_map(|call| (!call.file.is_empty()).then_some(call.file.as_str()))
            .unwrap_or("")
    }
}

fn number(value: &Value) -> u64 {
    match value {
        Value::Number(value) => value.as_u64().unwrap_or(0),
        Value::String(value) => value.parse().unwrap_or(0),
        _ => 0,
    }
}

fn position(item: &ContextItem) -> (String, u64, u64, String) {
    (
        item.call.file.clone(),
        number(&item.call.line),
        number(&item.call.col),
        item.call.name.clone(),
    )
}

fn dependencies(item: &ContextItem, defined: &HashSet<String>) -> HashSet<String> {
    item.call
        .args
        .iter()
        .filter(|argument| {
            argument.init_type == ARG_INIT_VARREF
                && defined.contains(&argument.value)
                && argument.value != item.var
        })
        .map(|argument| argument.value.clone())
        .collect()
}

pub fn consumer_selected(path: &str, include: &[String], exclude: &[String]) -> bool {
    if !include.is_empty() && !include.iter().any(|pattern| glob_match(pattern, path)) {
        return false;
    }
    !exclude.iter().any(|pattern| glob_match(pattern, path))
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let mut expression = String::from("^");
    let mut chars = pattern.chars();
    while let Some(character) = chars.next() {
        match character {
            '*' => expression.push_str(".*"),
            '?' => expression.push('.'),
            '[' => {
                let mut class = String::new();
                let mut closed = false;
                for next in chars.by_ref() {
                    if next == ']' {
                        closed = true;
                        break;
                    }
                    class.push(next);
                }
                if closed && !class.is_empty() {
                    if class.starts_with('!') {
                        class.replace_range(..1, "^");
                    }
                    expression.push('[');
                    expression.push_str(&class);
                    expression.push(']');
                } else {
                    expression.push_str("\\[");
                    expression.push_str(&regex::escape(&class));
                }
            }
            _ => expression.push_str(&regex::escape(&character.to_string())),
        }
    }
    expression.push('$');
    regex::Regex::new(&expression)
        .map(|regex| regex.is_match(text))
        .unwrap_or(false)
}

impl Generator {
    pub fn find_context_function(&self, call: &ContextCall) -> Option<usize> {
        let by_name = self
            .analysis
            .functions
            .iter()
            .enumerate()
            .filter(|(_, function)| function.name == call.name)
            .collect::<Vec<_>>();
        let exact = by_name
            .iter()
            .copied()
            .filter(|(_, function)| function.params.len() == call.args.len())
            .collect::<Vec<_>>();
        let candidates = if exact.is_empty() {
            by_name
                .into_iter()
                .filter(|(_, function)| function.params.len() <= call.args.len())
                .collect::<Vec<_>>()
        } else {
            exact
        };
        let by_qname = candidates
            .iter()
            .copied()
            .filter(|(_, function)| function.qname == call.qname)
            .collect::<Vec<_>>();
        by_qname
            .first()
            .or_else(|| candidates.first())
            .map(|(index, _)| *index)
    }

    pub fn context_function(&self, index: usize) -> &Function {
        &self.analysis.functions[index]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_supports_paths_and_character_classes() {
        assert!(consumer_selected(
            "/src/tools/main.c",
            &["*/tools/*".into()],
            &[]
        ));
        assert!(!consumer_selected(
            "/src/test/main.c",
            &["*/tools/*".into()],
            &[]
        ));
        assert!(glob_match("file.[ch]", "file.c"));
        assert!(glob_match("file.[!x]", "file.h"));
        assert!(!glob_match("file.[!x]", "file.x"));
    }
}
