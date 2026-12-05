use super::super::{
    GenResult, Generator, AFLPLUSPLUS_PREFIX, AFLPLUSPLUS_SUFFIX, FUNC_CONSTRUCTOR, FUNC_CXXMETHOD,
    FUNC_DEFAULT_CONSTRUCTOR, FUNC_STATIC, GEN_ARRAY, GEN_BUILTIN, GEN_CFILE, GEN_CLASS,
    GEN_CSTRING, GEN_CXXSTRING, GEN_ENUM, GEN_FUNCTION, GEN_INCOMPLETE, GEN_INPUT_FILE,
    GEN_OUTPUT_FILE, GEN_POINTER, GEN_QUALIFIER, GEN_REFSTRING, GEN_STRUCT, GEN_UNION, GEN_UNKNOWN,
    GEN_VOID, GEN_WSTRING, LIBFUZZER_PREFIX, LIBFUZZER_SUFFIX, SC_STATIC,
};
use super::{
    consumer_selected, ConsumerContext, ContextCall, ContextItem, ARG_INIT_CONST, ARG_INIT_UNKNOWN,
    ARG_INIT_VARADDR, ARG_INIT_VARREF,
};
use crate::analysis::{Function, GenTypeInfo};
use crate::toolchain::TargetType;
use crate::{Error, Result};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct ContextGenerationOptions {
    pub context_json: Option<PathBuf>,
    pub max_wrappers: usize,
    pub consumer_include: Vec<String>,
    pub consumer_exclude: Vec<String>,
}

impl Default for ContextGenerationOptions {
    fn default() -> Self {
        Self {
            context_json: None,
            max_wrappers: 10,
            consumer_include: Vec::new(),
            consumer_exclude: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ContextStats {
    pub total: usize,
    pub filtered: usize,
    pub generated: usize,
    pub missing_definition: usize,
    pub empty: usize,
    pub static_callee: usize,
    pub unbound_object: usize,
    pub rejected: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ContextReport {
    pub stats: ContextStats,
    pub unbound_args: usize,
    pub dropped_calls: BTreeMap<String, usize>,
    pub added_releases: BTreeMap<String, usize>,
    pub kept_passed: BTreeMap<String, usize>,
    pub released_results: BTreeMap<String, usize>,
    pub guards_emitted: usize,
    pub sources: Vec<PathBuf>,
}

type ResolvedContext = Vec<(ContextItem, usize)>;
type ContextSelection = (Option<ResolvedContext>, Option<(String, String)>);

struct ContextEngine<'a> {
    generator: &'a mut Generator,
    total_context: Vec<Vec<ContextItem>>,
    ctx_vars: HashSet<String>,
    enum_consts: Option<HashSet<String>>,
    unbound_args: usize,
    dropped_calls: BTreeMap<String, usize>,
    added_releases: BTreeMap<String, usize>,
    releasers: HashMap<String, ContextCall>,
    addr_vars: HashSet<String>,
    created_vars: Vec<(String, String)>,
    released_vars: HashSet<String>,
    passed_vars: HashSet<String>,
    kept_passed: BTreeMap<String, usize>,
    guard_idx: usize,
    guards_emitted: usize,
    released_results: BTreeMap<String, usize>,
    transfer_sites: HashSet<(String, usize)>,
    sources: Vec<PathBuf>,
}

impl Generator {
    pub fn gen_context(&mut self, options: ContextGenerationOptions) -> Result<ContextReport> {
        let path = options.context_json.clone().unwrap_or_else(|| {
            self.library_root
                .join(".futag-consumer/futag-contexts.json")
        });
        if !path.exists() {
            return Err(Error::InvalidPath(format!(
                "-- [Futag]: Incorrect path to consumer context file: {}",
                path.display()
            )));
        }
        let contexts: Vec<ConsumerContext> = serde_json::from_reader(fs::File::open(path)?)?;
        self.max_wrappers = options.max_wrappers;
        self.gen_anonymous = false;
        let mut engine = ContextEngine {
            generator: self,
            total_context: Vec::new(),
            ctx_vars: HashSet::new(),
            enum_consts: None,
            unbound_args: 0,
            dropped_calls: BTreeMap::new(),
            added_releases: BTreeMap::new(),
            releasers: HashMap::new(),
            addr_vars: HashSet::new(),
            created_vars: Vec::new(),
            released_vars: HashSet::new(),
            passed_vars: HashSet::new(),
            kept_passed: BTreeMap::new(),
            guard_idx: 0,
            guards_emitted: 0,
            released_results: BTreeMap::new(),
            transfer_sites: HashSet::new(),
            sources: Vec::new(),
        };
        let result = engine.run(contexts, options);
        engine.generator.context_exit_lines.clear();
        result
    }
}

impl<'a> ContextEngine<'a> {
    fn run(
        &mut self,
        contexts: Vec<ConsumerContext>,
        options: ContextGenerationOptions,
    ) -> Result<ContextReport> {
        let mut stats = ContextStats::default();
        for context in contexts {
            if !consumer_selected(
                context.file(),
                &options.consumer_include,
                &options.consumer_exclude,
            ) {
                stats.filtered += 1;
            } else {
                self.total_context.push(context.ordered_calls());
            }
        }
        stats.total = self.total_context.len() + stats.filtered;
        if self.total_context.is_empty() && stats.filtered == 0 {
            return Err(Error::Generation(
                "-- [Futag] empty context, exited!".to_owned(),
            ));
        }
        self.learn_releasers();
        self.learn_transfers();

        for context in self.total_context.clone() {
            self.generator.state.reset();
            self.generator.context_exit_lines.clear();
            self.generator.var_idx = 0;
            self.ctx_vars = context
                .iter()
                .filter(|item| !item.var.is_empty())
                .map(|item| item.var.clone())
                .collect();
            self.ctx_vars.extend(context.iter().flat_map(|item| {
                item.call.args.iter().filter_map(|argument| {
                    (argument.init_type == ARG_INIT_VARADDR && !argument.value.is_empty())
                        .then_some(argument.value.clone())
                })
            }));

            let mut resolved = Vec::new();
            let mut missing = None;
            for item in context {
                let Some(index) = self.generator.find_context_function(&item.call) else {
                    missing = Some(item.call.name.clone());
                    break;
                };
                resolved.push((item, index));
            }
            if missing.is_some() {
                stats.missing_definition += 1;
                continue;
            }
            let (kept, reason) = self.select_context_calls(resolved);
            if let Some((bucket, _)) = reason {
                match bucket.as_str() {
                    "static_callee" => stats.static_callee += 1,
                    "unbound_object" => stats.unbound_object += 1,
                    _ => stats.rejected += 1,
                }
                continue;
            }
            let Some(kept) = kept else {
                stats.rejected += 1;
                continue;
            };
            let kept = self.add_missing_releases(kept);
            self.addr_vars.clear();
            self.created_vars.clear();
            self.released_vars.clear();
            self.passed_vars.clear();
            self.guard_idx = 0;
            let mut target = None;
            for (call, function) in kept {
                target = Some(function);
                self.gen_context_target_function(&call, function, 0)?;
            }
            let Some(target) = target else {
                stats.empty += 1;
                continue;
            };
            if self.gen_context_wrapper(target)? {
                stats.generated += 1;
            } else {
                stats.rejected += 1;
            }
        }

        Ok(ContextReport {
            stats,
            unbound_args: self.unbound_args,
            dropped_calls: self.dropped_calls.clone(),
            added_releases: self.added_releases.clone(),
            kept_passed: self.kept_passed.clone(),
            released_results: self.released_results.clone(),
            guards_emitted: self.guards_emitted,
            sources: self.sources.clone(),
        })
    }

    fn is_bound_name(&mut self, name: &str) -> bool {
        if self.ctx_vars.contains(name) {
            return true;
        }
        if self.enum_consts.is_none() {
            self.enum_consts = Some(
                self.generator
                    .analysis
                    .enums
                    .iter()
                    .flat_map(|record| record.enum_values.iter())
                    .map(|value| value.field_name.clone())
                    .collect(),
            );
        }
        self.enum_consts
            .as_ref()
            .is_some_and(|constants| constants.contains(name))
    }

    fn call_blocker(
        &mut self,
        item: &ContextItem,
        function: &Function,
    ) -> Option<(String, String)> {
        if function.storage_class == SC_STATIC
            && !matches!(function.func_type, FUNC_CXXMETHOD | FUNC_STATIC)
        {
            return Some(("static_callee".to_owned(), function.name.clone()));
        }
        for (index, argument) in item
            .call
            .args
            .iter()
            .take(function.params.len())
            .enumerate()
        {
            if matches!(argument.init_type, ARG_INIT_CONST | ARG_INIT_VARADDR) {
                continue;
            }
            if argument.init_type == ARG_INIT_VARREF && self.is_bound_name(&argument.value) {
                continue;
            }
            let blocked = function.params[index].gen_list.iter().any(|info| {
                matches!(
                    info.gen_type,
                    GEN_STRUCT
                        | GEN_CLASS
                        | GEN_UNION
                        | GEN_INCOMPLETE
                        | GEN_FUNCTION
                        | GEN_UNKNOWN
                )
            });
            if blocked {
                return Some((
                    "unbound_object".to_owned(),
                    format!("{}({})", function.name, argument.value),
                ));
            }
        }
        None
    }

    fn select_context_calls(&mut self, resolved: Vec<(ContextItem, usize)>) -> ContextSelection {
        let mut kept = Vec::new();
        for (item, index) in resolved {
            let function = self.generator.analysis.functions[index].clone();
            if let Some(reason) = self.call_blocker(&item, &function) {
                if !item.var.is_empty() {
                    return (None, Some(reason));
                }
                *self.dropped_calls.entry(reason.0).or_default() += 1;
            } else {
                kept.push((item, index));
            }
        }
        (Some(kept), None)
    }

    fn learn_releasers(&mut self) {
        let mut counts: HashMap<String, HashMap<String, (usize, ContextCall)>> = HashMap::new();
        for context in &self.total_context {
            let inits = context
                .iter()
                .filter(|item| !item.var.is_empty())
                .map(|item| (item.var.clone(), item.call.name.clone()))
                .collect::<HashMap<_, _>>();
            for item in context {
                if !item.var.is_empty() || item.call.args.len() != 1 {
                    continue;
                }
                let argument = &item.call.args[0];
                if argument.init_type != ARG_INIT_VARREF {
                    continue;
                }
                let Some(init) = inits.get(&argument.value) else {
                    continue;
                };
                if !Generator::is_release_name(&item.call.name) {
                    continue;
                }
                let entry = counts
                    .entry(init.clone())
                    .or_default()
                    .entry(item.call.name.clone())
                    .or_insert_with(|| (0, item.call.clone()));
                entry.0 += 1;
            }
        }
        self.releasers = counts
            .into_iter()
            .filter_map(|(init, candidates)| {
                candidates
                    .into_iter()
                    .max_by(
                        |(left_name, (left_count, _)), (right_name, (right_count, _))| {
                            left_count
                                .cmp(right_count)
                                .then_with(|| left_name.cmp(right_name))
                        },
                    )
                    .map(|(_, (_, template))| (init, template))
            })
            .collect();
    }

    fn result_releaser(&mut self, function: &Function) -> Option<ContextCall> {
        if !function.return_type.type_name().trim().ends_with('*') {
            return None;
        }
        let mut template = self.releasers.get(&function.name).cloned();
        if template.is_none() && Generator::is_creator_name(&function.name) {
            template = self
                .generator
                .releaser_by_signature(&function.name)
                .map(|release| ContextCall {
                    name: release.name.clone(),
                    qname: release.name,
                    args: vec![super::ContextArgument {
                        init_type: ARG_INIT_VARREF,
                        value: String::new(),
                        var_type: String::new(),
                    }],
                    ..ContextCall::default()
                });
        }
        let template = template?;
        let index = self.generator.find_context_function(&template)?;
        let function = self.generator.analysis.functions[index].clone();
        self.call_blocker(
            &ContextItem {
                var: String::new(),
                call: ContextCall {
                    args: Vec::new(),
                    ..template.clone()
                },
            },
            &function,
        )
        .is_none()
        .then_some(template)
    }

    fn learn_transfers(&mut self) {
        let mut seen: HashMap<(String, usize), (usize, usize)> = HashMap::new();
        for context in &self.total_context {
            let created = context
                .iter()
                .filter(|item| !item.var.is_empty())
                .map(|item| item.var.clone())
                .collect::<HashSet<_>>();
            let released = context
                .iter()
                .filter(|item| {
                    item.var.is_empty()
                        && item.call.args.len() == 1
                        && Generator::is_release_name(&item.call.name)
                })
                .filter_map(|item| item.call.args.first().map(|arg| arg.value.clone()))
                .collect::<HashSet<_>>();
            for item in context {
                for (index, argument) in item.call.args.iter().enumerate().skip(1) {
                    if argument.init_type == ARG_INIT_VARREF && created.contains(&argument.value) {
                        let counts = seen.entry((item.call.name.clone(), index)).or_default();
                        if released.contains(&argument.value) {
                            counts.0 += 1;
                        } else {
                            counts.1 += 1;
                        }
                    }
                }
            }
        }
        self.transfer_sites = seen
            .into_iter()
            .filter(|(_, (released, kept))| *released == 0 && *kept > 0)
            .map(|(site, _)| site)
            .collect();
    }

    fn passed_on(&self, call: &ContextCall) -> HashSet<String> {
        call.args
            .iter()
            .enumerate()
            .filter(|(index, argument)| {
                *index >= 1
                    && self.transfer_sites.contains(&(call.name.clone(), *index))
                    && argument.init_type == ARG_INIT_VARREF
                    && !argument.value.is_empty()
            })
            .map(|(_, argument)| argument.value.clone())
            .collect()
    }

    fn add_missing_releases(
        &mut self,
        kept: Vec<(ContextItem, usize)>,
    ) -> Vec<(ContextItem, usize)> {
        let mut released = HashSet::new();
        let mut passed = HashSet::new();
        for (item, _) in &kept {
            if item.var.is_empty()
                && item.call.args.len() == 1
                && Generator::is_release_name(&item.call.name)
            {
                released.insert(item.call.args[0].value.clone());
            }
            passed.extend(self.passed_on(&item.call));
        }
        let mut added = Vec::new();
        for (item, _) in kept.iter().rev() {
            if item.var.is_empty() || released.contains(&item.var) {
                continue;
            }
            if passed.contains(&item.var) {
                *self.kept_passed.entry(item.call.name.clone()).or_default() += 1;
                continue;
            }
            let mut template = self.releasers.get(&item.call.name).cloned();
            if template.is_none() {
                template = self
                    .generator
                    .releaser_by_signature(&item.call.name)
                    .map(|release| ContextCall {
                        name: release.name.clone(),
                        qname: release.name.clone(),
                        str_stmt: format!("{}()", release.name),
                        args: vec![super::ContextArgument {
                            init_type: ARG_INIT_VARREF,
                            value: String::new(),
                            var_type: String::new(),
                        }],
                        ..ContextCall::default()
                    });
            }
            let Some(mut template) = template else {
                continue;
            };
            template.args[0].value = item.var.clone();
            template.str_stmt = format!("{}({})", template.name, item.var);
            let Some(index) = self.generator.find_context_function(&template) else {
                continue;
            };
            let function = self.generator.analysis.functions[index].clone();
            let new_item = ContextItem {
                var: String::new(),
                call: template.clone(),
            };
            if self.call_blocker(&new_item, &function).is_some() {
                continue;
            }
            *self
                .added_releases
                .entry(template.name.clone())
                .or_default() += 1;
            released.insert(item.var.clone());
            added.push((new_item, index));
        }
        let mut result = kept;
        result.extend(added);
        result
    }

    fn guard_lines(&mut self, guard: &str, result: &str) -> Vec<String> {
        if guard.is_empty() || !guard.contains("@R") {
            return Vec::new();
        }
        let mut lines = vec![format!("if ({}) {{\n", guard.replace("@R", result))];
        lines.extend(
            self.generator
                .state
                .gen_free
                .iter()
                .map(|line| format!("    {line}")),
        );
        lines.extend(self.exit_releases(Some(result)));
        lines.extend(["    return 0;\n".to_owned(), "}\n".to_owned()]);
        self.guards_emitted += 1;
        lines
    }

    fn exit_releases(&mut self, skip: Option<&str>) -> Vec<String> {
        let created = self.created_vars.clone();
        let mut lines = Vec::new();
        for (variable, init) in created.into_iter().rev() {
            if self.released_vars.contains(&variable)
                || self.passed_vars.contains(&variable)
                || skip == Some(variable.as_str())
            {
                continue;
            }
            let name = self
                .releasers
                .get(&init)
                .map(|call| call.name.clone())
                .or_else(|| {
                    self.generator
                        .releaser_by_signature(&init)
                        .map(|release| release.name)
                });
            if let Some(name) = name {
                lines.push(format!("    {name}({variable});\n"));
            }
        }
        lines
    }

    fn gen_context_with_producers(
        &mut self,
        call: &ContextItem,
        function_index: usize,
        param_id: usize,
        name: &str,
        producers: &[(usize, Vec<GenTypeInfo>)],
    ) -> Result<()> {
        let saved = self.generator.state.clone();
        for (producer, _) in producers {
            self.generator.state.var_function_idx += 1;
            self.generator.state.gen_lines.push("\n".to_owned());
            self.generator.state.param_list.push(name.to_owned());
            let generation = self.generator.gen_var_function(name, *producer);
            let source = self.generator.analysis.functions[function_index]
                .location
                .fullpath
                .clone();
            let headers = self.generator.compiled_headers(&source);
            self.generator.add_headers(headers);
            self.generator.append_gen(generation);
            self.gen_context_target_function(call, function_index, param_id + 1)?;
            self.generator.state = saved.clone();
        }
        Ok(())
    }

    fn refresh_early_exit(&mut self) {
        self.generator.context_exit_lines = self.exit_releases(None);
    }

    fn gen_context_target_function(
        &mut self,
        call: &ContextItem,
        function_index: usize,
        param_id: usize,
    ) -> Result<bool> {
        self.refresh_early_exit();
        let function = self.generator.analysis.functions[function_index].clone();
        let malloc_free = ["unsigned char *", "char *"];
        if param_id == function.params.len() {
            if function.qname.contains("(anonymous namespace)") {
                self.generator.state.curr_func_log =
                    "This function is in anonymous namespace!".to_owned();
                self.generator.state.gen_this_function = false;
            }
            let parent = if matches!(
                function.func_type,
                FUNC_CXXMETHOD | FUNC_CONSTRUCTOR | FUNC_DEFAULT_CONSTRUCTOR
            ) {
                let parent = self
                    .generator
                    .analysis
                    .records
                    .iter()
                    .find(|record| record.hash == function.parent_hash)
                    .cloned();
                if parent.is_none() {
                    self.generator.state.gen_this_function = false;
                }
                parent
            } else {
                None
            };
            let params = self
                .generator
                .state
                .param_list
                .iter()
                .map(|param| format!("{param} "))
                .collect::<Vec<_>>()
                .join(",");
            self.generator.state.param_list.clear();
            let mut lines = Vec::new();
            let guard = call.call.guard.clone();
            if !call.var.is_empty() {
                lines.push(format!(
                    "{} {} = {}({});\n",
                    function.return_type.type_name(),
                    call.var,
                    function.name,
                    params
                ));
                lines.extend(self.guard_lines(&guard, &call.var));
                self.created_vars
                    .push((call.var.clone(), call.call.name.clone()));
                if malloc_free.contains(&function.return_type.type_name()) {
                    lines.extend([
                        format!("if({}){{\n", call.var),
                        format!("    free({});\n", call.var),
                        format!("    {} = NULL;\n", call.var),
                        "}\n".to_owned(),
                    ]);
                }
            } else if matches!(
                function.func_type,
                FUNC_CXXMETHOD | FUNC_CONSTRUCTOR | FUNC_DEFAULT_CONSTRUCTOR
            ) {
                let Some(parent) = parent else {
                    return Ok(false);
                };
                let class_name = parent.qname.replace("::(anonymous namespace)", "");
                if matches!(
                    function.func_type,
                    FUNC_CONSTRUCTOR | FUNC_DEFAULT_CONSTRUCTOR
                ) {
                    lines.push(format!(
                        "    //declare the RECORD and call constructor\n    {class_name} futag_target({params});\n"
                    ));
                } else {
                    let has_default = self.generator.analysis.functions.iter().any(|candidate| {
                        candidate.parent_hash == function.parent_hash
                            && candidate.func_type == FUNC_DEFAULT_CONSTRUCTOR
                    });
                    if !has_default {
                        self.generator.state.gen_this_function = false;
                        return Ok(false);
                    }
                    lines.push(format!(
                        "//declare the RECORD first\n{class_name} futag_target;\n//METHOD CALL\nfutag_target.{}({params});\n",
                        function.name
                    ));
                }
            } else {
                lines.push("//FUNCTION_CALL\n".to_owned());
                if malloc_free.contains(&function.return_type.type_name()) {
                    lines.push(format!(
                        "{} futag_target = {}({});\n",
                        function.return_type.type_name(),
                        function.qname,
                        params
                    ));
                    lines.extend([
                        "if(futag_target){\n".to_owned(),
                        "    free(futag_target);\n".to_owned(),
                        "    futag_target = NULL;\n".to_owned(),
                        "}\n".to_owned(),
                    ]);
                } else if let Some(template) = self.result_releaser(&function) {
                    self.guard_idx += 1;
                    let result = format!("futag_r{}", self.guard_idx);
                    lines.push(format!(
                        "{} {result} = {}({});\n",
                        function.return_type.type_name(),
                        function.qname,
                        params
                    ));
                    lines.extend(self.guard_lines(&guard, &result));
                    lines.push(format!("if ({result}) {}({result});\n", template.name));
                    *self
                        .released_results
                        .entry(template.name.clone())
                        .or_default() += 1;
                } else if !guard.is_empty() && function.return_type.type_name().trim() != "void" {
                    self.guard_idx += 1;
                    let result = format!("futag_r{}", self.guard_idx);
                    lines.push(format!(
                        "{} {result} = {}({});\n",
                        function.return_type.type_name(),
                        function.qname,
                        params
                    ));
                    lines.extend(self.guard_lines(&guard, &result));
                } else {
                    lines.push(format!("{}({});\n", function.qname, params));
                }
                if call.call.args.len() == 1 && Generator::is_release_name(&function.name) {
                    self.released_vars.insert(call.call.args[0].value.clone());
                }
                self.passed_vars.extend(self.passed_on(&call.call));
            }
            self.generator.append_gen(GenResult::lines(lines));
            return Ok(true);
        }

        let current_param = function.params[param_id].clone();
        let mut current_name = if current_param.gen_list.len() > 1 {
            format!("_{}", current_param.param_name)
        } else {
            current_param.param_name.clone()
        };
        let previous_param_name = format!("{current_name}{}", self.generator.var_idx);
        current_name = format!("{current_name}{}", self.generator.var_idx);
        self.generator.var_idx += 1;
        if current_param.gen_list.is_empty() {
            self.generator.state.gen_this_function = false;
            return Ok(false);
        }
        let argument = call.call.args[param_id].clone();
        let mut init_type = argument.init_type;
        if init_type == ARG_INIT_VARREF && !self.is_bound_name(&argument.value) {
            init_type = ARG_INIT_UNKNOWN;
            self.unbound_args += 1;
        }
        if init_type == ARG_INIT_VARADDR
            && !argument.value.is_empty()
            && !argument.var_type.is_empty()
        {
            if self.addr_vars.insert(argument.value.clone()) {
                self.generator.append_gen(GenResult::lines(vec![
                    format!("{} {};\n", argument.var_type, argument.value),
                    format!(
                        "memset(&{}, 0, sizeof({}));\n",
                        argument.value, argument.value
                    ),
                ]));
            }
            self.generator
                .state
                .param_list
                .push(format!("&{}", argument.value));
            return self.gen_context_target_function(call, function_index, param_id + 1);
        }
        if init_type == ARG_INIT_VARREF {
            self.generator.state.param_list.push(argument.value);
            return self.gen_context_target_function(call, function_index, param_id + 1);
        }
        if init_type == ARG_INIT_CONST {
            self.generator.state.param_list.push(current_name.clone());
            self.generator.append_gen(GenResult::lines(vec![format!(
                "{} {} = {};\n",
                current_param.param_type, current_name, argument.value
            )]));
            return self.gen_context_target_function(call, function_index, param_id + 1);
        }

        let mut generate = true;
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
            let mut previous_name = previous_param_name;
            for info in &current_param.gen_list {
                match info.gen_type {
                    GEN_BUILTIN => {
                        let (kind, name, generation) = self.generator.gen_builtin_param(
                            &function,
                            param_id,
                            info,
                            &current_name,
                        );
                        current_name = name;
                        self.generator.append_gen(generation);
                        if kind != "value" {
                            break;
                        }
                    }
                    GEN_CFILE => {
                        current_name = format!("fc_{current_name}");
                        self.generator.state.file_idx += 1;
                        let generation = self.generator.gen_input_file(&current_name, info);
                        self.generator.append_gen(generation);
                    }
                    GEN_CSTRING | GEN_REFSTRING => {
                        if Generator::is_file_param(&current_param)
                            && current_param.gen_list.len() == 1
                        {
                            current_name = format!("f_{current_name}");
                            self.generator.state.file_idx += 1;
                            let generation = self.generator.gen_input_file(&current_name, info);
                            self.generator.append_gen(generation);
                        } else {
                            current_name = format!("str_{current_name}");
                            self.generator.state.dyn_cstring_size_idx += 1;
                            let index = self.generator.state.dyn_cstring_size_idx;
                            let generation = self.generator.gen_cstring(&current_name, info, index);
                            self.generator.append_gen(generation);
                        }
                    }
                    GEN_WSTRING => {
                        if Generator::is_file_param(&current_param)
                            && current_param.gen_list.len() == 1
                        {
                            current_name = format!("f_{current_name}");
                            self.generator.state.file_idx += 1;
                            let generation = self.generator.gen_input_file(&current_name, info);
                            self.generator.append_gen(generation);
                        } else {
                            current_name = format!("strw_{current_name}");
                            self.generator.state.dyn_wstring_size_idx += 1;
                            let index = self.generator.state.dyn_wstring_size_idx;
                            let generation = self.generator.gen_wstring(&current_name, info, index);
                            self.generator.append_gen(generation);
                        }
                    }
                    GEN_CXXSTRING => {
                        current_name = format!("str_{current_name}");
                        self.generator.state.dyn_cxxstring_size_idx += 1;
                        let index = self.generator.state.dyn_cxxstring_size_idx;
                        let generation = self.generator.gen_cxxstring(&current_name, info, index);
                        self.generator.append_gen(generation);
                    }
                    GEN_ENUM => {
                        current_name = format!("e_{current_name}");
                        if let Some(enum_index) = self.generator.find_enum(info) {
                            let compiler =
                                self.generator.compile_command(&function.location.fullpath);
                            let generation = self.generator.gen_enum(
                                &self.generator.analysis.enums[enum_index],
                                &current_name,
                                info,
                                &compiler,
                            );
                            self.generator.append_gen(generation);
                        } else {
                            self.generator.state.curr_func_log.push_str(&format!(
                                "- Can not generate for enum: {}\n",
                                info.type_name
                            ));
                            generate = false;
                        }
                    }
                    GEN_UNION => {
                        current_name = format!("u_{current_name}");
                        self.generator
                            .append_gen(Generator::gen_union(&current_name, info));
                    }
                    GEN_ARRAY => {
                        current_name = format!("a_{current_name}");
                        self.generator
                            .append_gen(Generator::gen_array(&current_name, info));
                    }
                    GEN_QUALIFIER => {
                        current_name = format!("q_{current_name}");
                        self.generator.append_gen(Generator::gen_qualifier(
                            &current_name,
                            &previous_name,
                            info,
                        ));
                    }
                    GEN_POINTER => {
                        current_name = format!("p_{current_name}");
                        self.generator.append_gen(Generator::gen_pointer(
                            &current_name,
                            &previous_name,
                            info,
                        ));
                    }
                    _ => {}
                }
                previous_name = current_name.clone();
            }
            if !generate {
                self.generator.state.gen_this_function = false;
            }
            self.generator.state.gen_lines.push("\n".to_owned());
            self.generator.state.param_list.push(current_name);
            return self.gen_context_target_function(call, function_index, param_id + 1);
        }

        match current_param.gen_list[0].gen_type {
            GEN_STRUCT => {
                current_name = format!("s_{current_name}");
                let producers = self
                    .generator
                    .search_return_types(&current_param.gen_list, &function);
                if !producers.is_empty() {
                    self.gen_context_with_producers(
                        call,
                        function_index,
                        param_id,
                        &current_name,
                        &producers,
                    )?;
                } else if let Some(typedef) = self
                    .generator
                    .analysis
                    .typedefs
                    .iter()
                    .find(|typedef| typedef.underlying_type == current_param.gen_list[0].type_name)
                    .cloned()
                {
                    let generated = vec![GenTypeInfo {
                        base_type_name: typedef.underlying_type.clone(),
                        gen_type: GEN_STRUCT,
                        gen_type_name: "_STRUCT".to_owned(),
                        length: 0,
                        local_qualifier: String::new(),
                        type_name: typedef.name.clone(),
                    }];
                    let producers = self.generator.search_return_types(&generated, &function);
                    if !producers.is_empty() {
                        self.gen_context_with_producers(
                            call,
                            function_index,
                            param_id,
                            &current_name,
                            &producers,
                        )?;
                    } else if let Some(record) = self
                        .generator
                        .analysis
                        .records
                        .iter()
                        .find(|record| {
                            let mut words = current_param.gen_list[0].type_name.split(' ');
                            words.nth(1).is_some_and(|name| {
                                record.kind.unwrap_or(record.record_type)
                                    == super::super::STRUCT_RECORD
                                    && record.name == name
                                    && record.is_simple
                            })
                        })
                        .cloned()
                    {
                        let generation = self.generator.gen_struct(
                            &current_name,
                            &record,
                            &current_param.gen_list[0],
                            &function,
                        );
                        self.generator.append_gen(generation);
                    } else {
                        generate = false;
                    }
                } else {
                    generate = false;
                }
            }
            GEN_CLASS => {
                current_name = format!("c_{current_name}");
                let producers = self
                    .generator
                    .search_return_types(&current_param.gen_list, &function);
                if !producers.is_empty() {
                    self.gen_context_with_producers(
                        call,
                        function_index,
                        param_id,
                        &current_name,
                        &producers,
                    )?;
                } else if let Some(record) = self
                    .generator
                    .analysis
                    .records
                    .iter()
                    .find(|record| {
                        record.kind.unwrap_or(record.record_type) == super::super::CLASS_RECORD
                            && record.name == current_param.gen_list[0].type_name
                    })
                    .cloned()
                {
                    let generations = self.generator.gen_class(&current_name, &record);
                    let saved = self.generator.state.clone();
                    for generation in generations {
                        self.generator.append_gen(generation);
                        self.generator.state.gen_lines.push("\n".to_owned());
                        self.generator.state.param_list.push(current_name.clone());
                        self.generator.state.var_function_idx += 1;
                        self.gen_context_target_function(call, function_index, param_id + 1)?;
                        self.generator.state = saved.clone();
                    }
                } else {
                    generate = false;
                }
            }
            GEN_INCOMPLETE | GEN_VOID | GEN_FUNCTION | GEN_UNKNOWN => {
                self.generator.state.curr_func_log.push_str(&format!(
                    "- Can not generate for object: {}\n",
                    current_param.gen_list[0].type_name
                ));
                generate = false;
            }
            _ => {}
        }
        if !generate {
            self.generator.state.gen_this_function = false;
        }
        self.generator.state.gen_lines.push("\n".to_owned());
        self.generator.state.param_list.push(current_name);
        self.gen_context_target_function(call, function_index, param_id + 1)
    }

    fn gen_context_wrapper(&mut self, function_index: usize) -> Result<bool> {
        let function = self.generator.analysis.functions[function_index].clone();
        if function.qname.contains("(anonymous namespace)") {
            self.generator.state.curr_func_log =
                "This function is in anonymous namespace!".to_owned();
            self.generator.state.gen_this_function = false;
        }
        if matches!(
            function.func_type,
            FUNC_CXXMETHOD | FUNC_CONSTRUCTOR | FUNC_DEFAULT_CONSTRUCTOR
        ) && !self
            .generator
            .analysis
            .records
            .iter()
            .any(|record| record.hash == function.parent_hash)
        {
            self.generator.state.gen_this_function = false;
        }
        let no_input = self.generator.state.buffer_size.is_empty()
            && self.generator.state.dyn_cstring_size_idx == 0
            && self.generator.state.dyn_cxxstring_size_idx == 0
            && self.generator.state.dyn_wstring_size_idx == 0
            && self.generator.state.file_idx == 0;
        if no_input || !self.generator.state.gen_this_function {
            self.generator.write_log(&function, false)?;
            return Ok(false);
        }
        let Some(path) = self.generator.next_wrapper_path(&function, false) else {
            return Ok(false);
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut output = String::new();
        for line in self.generator.gen_header(&function.location.fullpath) {
            output.push_str(&line);
        }
        output.push('\n');
        output.push_str(match self.generator.target_type {
            TargetType::LibFuzzer => LIBFUZZER_PREFIX,
            TargetType::AflPlusPlus => AFLPLUSPLUS_PREFIX,
        });
        let mut check = format!(
            "{}*sizeof(wchar_t) + {}*sizeof(char) + {} + {}",
            self.generator.state.dyn_wstring_size_idx,
            self.generator.state.dyn_cxxstring_size_idx,
            self.generator.state.dyn_cstring_size_idx,
            self.generator.state.file_idx
        );
        if !self.generator.state.buffer_size.is_empty() {
            check.push_str(" + ");
            check.push_str(&self.generator.state.buffer_size.join(" + "));
        }
        output.push_str(&format!("    if (Fuzz_Size < {check}) return 0;\n"));
        for line in self.generator.gen_dynamic_sizes() {
            output.push_str(&line);
        }
        output.push_str("    uint8_t * futag_pos = Fuzz_Data;\n");
        if self.generator.backend != super::super::GeneratorBackend::Memcpy {
            output.push_str("    FuzzedDataProvider provider(Fuzz_Data, Fuzz_Size);\n");
        }
        for line in &self.generator.state.gen_lines {
            output.push_str("    ");
            output.push_str(line);
        }
        output.push_str("    //FREE\n");
        for line in &self.generator.state.gen_free {
            output.push_str("    ");
            output.push_str(line);
        }
        output.push_str(match self.generator.target_type {
            TargetType::LibFuzzer => LIBFUZZER_SUFFIX,
            TargetType::AflPlusPlus => AFLPLUSPLUS_SUFFIX,
        });
        fs::write(&path, output)?;
        self.sources.push(path);
        Ok(true)
    }
}
