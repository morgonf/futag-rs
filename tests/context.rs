use futag::generator::{
    consumer_selected, ConsumerContext, ContextCall, Generator, GeneratorConfig, ARG_INIT_VARREF,
};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;

const CASES: &[&str] = &[
    "01_create_target",
    "02_interleaved_init_modify",
    "03_nested_producer",
    "04_const_and_fuzzed",
    "05_branch_paths",
    "06_cleanup_after_target",
    "07_same_var_name",
    "08_cxx_overload",
    "09_missing_definition",
    "10_literals",
    "11_producer_after_modify",
];

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/consumer_contexts")
}

fn load_case(name: &str) -> (Vec<ConsumerContext>, Value) {
    let directory = fixtures().join("cases").join(name);
    let contexts =
        serde_json::from_slice(&fs::read(directory.join("futag-contexts.json")).unwrap()).unwrap();
    let expected =
        serde_json::from_slice(&fs::read(directory.join("expected.json")).unwrap()).unwrap();
    (contexts, expected)
}

fn statements(context: &ConsumerContext) -> Vec<String> {
    context
        .ordered_calls()
        .into_iter()
        .map(|item| item.call.str_stmt)
        .collect()
}

#[test]
fn call_order_matches_upstream_fixtures() {
    for case in CASES {
        let (contexts, expected) = load_case(case);
        if expected.get("known_loss").is_some() {
            continue;
        }
        let actual = contexts.iter().map(statements).collect::<Vec<_>>();
        let expected =
            serde_json::from_value::<Vec<Vec<String>>>(expected["order"].clone()).unwrap();
        assert_eq!(actual, expected, "case {case}");
    }
}

#[test]
fn documented_analyzer_loss_matches_current_behavior() {
    let (contexts, _) = load_case("02_interleaved_init_modify");
    assert_eq!(
        statements(&contexts[0]),
        [
            "obj_create()",
            "obj_create_from(a)",
            "obj_modify(b, 2)",
            "obj_target(b, data, size)"
        ]
    );
}

#[test]
fn context_variables_are_defined_before_use() {
    for case in CASES {
        let (contexts, _) = load_case(case);
        for context in contexts {
            let defined = context
                .init_calls
                .keys()
                .collect::<std::collections::HashSet<_>>();
            let mut seen = std::collections::HashSet::new();
            for item in context.ordered_calls() {
                for argument in &item.call.args {
                    if argument.init_type == ARG_INIT_VARREF && defined.contains(&argument.value) {
                        assert!(
                            seen.contains(&argument.value) || argument.value == item.var,
                            "{} used before definition in {case}",
                            argument.value
                        );
                    }
                }
                if !item.var.is_empty() {
                    seen.insert(item.var);
                }
            }
        }
    }
}

#[test]
fn off_path_calls_are_dropped() {
    let (mut contexts, _) = load_case("05_branch_paths");
    let on_path = contexts[0]
        .cfg_blocks
        .iter()
        .map(|block| block.as_u64().unwrap())
        .collect::<std::collections::HashSet<_>>();
    let foreign = contexts[1]
        .modifying_calls
        .iter()
        .find(|call| {
            call.name == "obj_modify" && !on_path.contains(&call.cfg_block_id.as_u64().unwrap())
        })
        .unwrap()
        .clone();
    contexts[0].modifying_calls.push(foreign.clone());
    assert!(!statements(&contexts[0]).contains(&foreign.str_stmt));
}

fn generator_for_case(case: &str) -> (tempfile::TempDir, Generator) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    for directory in [".futag-analysis", ".futag-build", ".futag-install"] {
        fs::create_dir_all(root.join(directory)).unwrap();
    }
    let mut analysis: Value =
        serde_json::from_slice(&fs::read(fixtures().join("analysis.json")).unwrap()).unwrap();
    let extra = fixtures()
        .join("cases")
        .join(case)
        .join("extra-functions.json");
    if extra.exists() {
        let extra: Vec<Value> = serde_json::from_slice(&fs::read(extra).unwrap()).unwrap();
        analysis["functions"].as_array_mut().unwrap().extend(extra);
    }
    fs::write(
        root.join(".futag-analysis/futag-analysis-result.json"),
        serde_json::to_vec(&analysis).unwrap(),
    )
    .unwrap();
    fs::write(root.join(".futag-build/compile_commands.json"), "[]").unwrap();
    let generator = Generator::new(GeneratorConfig::new(root)).unwrap();
    (temp, generator)
}

#[test]
fn overload_is_resolved_by_arity() {
    let (_temp, generator) = generator_for_case("08_cxx_overload");
    let (contexts, expected) = load_case("08_cxx_overload");
    for item in contexts[0].ordered_calls() {
        if let Some(hash) = expected["resolve"].get(&item.call.str_stmt) {
            let index = generator.find_context_function(&item.call).unwrap();
            assert_eq!(
                generator.analysis.functions[index].hash,
                hash.as_str().unwrap()
            );
        }
    }
}

#[test]
fn too_few_arguments_do_not_resolve() {
    let (_temp, generator) = generator_for_case("01_create_target");
    let call: ContextCall = serde_json::from_value(serde_json::json!({
        "name": "obj_target",
        "qname": "obj_target",
        "args": [{"init_type": 0, "value": "o"}]
    }))
    .unwrap();
    assert_eq!(generator.find_context_function(&call), None);
}

#[test]
fn consumer_filters_match_python_fnmatch_use_cases() {
    assert!(consumer_selected(
        "/src/lib/tools/main.c",
        &["*/tools/*".into()],
        &["*/test/*".into()]
    ));
    assert!(!consumer_selected(
        "/src/lib/test/test_obj.c",
        &[],
        &["*/test/*".into()]
    ));
    assert!(!consumer_selected("", &["*/tools/*".into()], &[]));
    assert!(consumer_selected("", &[], &["*/test/*".into()]));
}

#[test]
fn fixture_analysis_is_valid_rust_model() {
    let path = fixtures().join("analysis.json");
    let analysis = futag::analysis::Analysis::load(&path).unwrap();
    assert!(analysis
        .functions
        .iter()
        .any(|function| function.name == "obj_count"));
}
