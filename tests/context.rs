use futag::generator::{
    consumer_selected, ConsumerContext, ContextCall, ContextGenerationOptions, Generator,
    GeneratorConfig, ARG_INIT_VARREF,
};
use serde_json::Value;
use std::collections::BTreeMap;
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
    let mut config = GeneratorConfig::new(root);
    config.output_path = "futag-context-fuzz-drivers".to_owned();
    let generator = Generator::new(config).unwrap();
    (temp, generator)
}

fn run_context_with(
    case: &str,
    edit: impl FnOnce(&mut Vec<ConsumerContext>),
    options: ContextGenerationOptions,
) -> (tempfile::TempDir, futag::generator::ContextReport) {
    let (temp, mut generator) = generator_for_case(case);
    let consumer = temp.path().join(".futag-consumer");
    fs::create_dir_all(&consumer).unwrap();
    let (mut contexts, _) = load_case(case);
    edit(&mut contexts);
    fs::write(
        consumer.join("futag-contexts.json"),
        serde_json::to_vec(&contexts).unwrap(),
    )
    .unwrap();
    let report = generator.gen_context(options).unwrap();
    (temp, report)
}

fn run_context(case: &str) -> (tempfile::TempDir, futag::generator::ContextReport) {
    run_context_with(case, |_| {}, ContextGenerationOptions::default())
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

#[test]
fn generated_context_wrappers_match_real_fixtures() {
    for case in CASES {
        let (contexts, expected) = load_case(case);
        if expected["source"] == "handwritten" || expected.get("known_loss").is_some() {
            continue;
        }
        let (_temp, report) = run_context(case);
        assert_eq!(report.stats.total, contexts.len(), "case {case}");
        assert_eq!(report.stats.generated, contexts.len(), "case {case}");
        assert_eq!(report.sources.len(), contexts.len(), "case {case}");
        let accounted = report.stats.filtered
            + report.stats.generated
            + report.stats.missing_definition
            + report.stats.empty
            + report.stats.static_callee
            + report.stats.unbound_object
            + report.stats.rejected;
        assert_eq!(accounted, report.stats.total, "case {case}");
        for source_path in &report.sources {
            let source = fs::read_to_string(source_path).unwrap();
            assert!(!source
                .chars()
                .any(|character| { matches!(character, '\u{0}'..='\u{8}' | '\u{b}'..='\u{1f}') }));
            let matched = expected["order"]
                .as_array()
                .unwrap()
                .iter()
                .any(|sequence| {
                    let mut start = 0;
                    sequence.as_array().unwrap().iter().all(|statement| {
                        let name = statement.as_str().unwrap().split('(').next().unwrap();
                        let Some(position) = source[start..].find(&format!("{name}(")) else {
                            return false;
                        };
                        start += position + 1;
                        true
                    })
                });
            assert!(matched, "no expected call order in case {case}:\n{source}");
        }
    }
}

#[test]
fn missing_definition_is_counted_without_sources() {
    let (_temp, report) = run_context("09_missing_definition");
    assert_eq!(report.stats.missing_definition, 1);
    assert_eq!(report.stats.generated, 0);
    assert!(report.sources.is_empty());
}

#[test]
fn context_constants_and_unbound_arguments_are_generated() {
    let (_temp, report) = run_context("04_const_and_fuzzed");
    let source = fs::read_to_string(&report.sources[0]).unwrap();
    assert!(source.contains("obj_configure(o ,MODE_SAFE ,str_input"));
    assert!(source.contains("dyn_cstring_size"));
    assert!(report.unbound_args > 0);
}

#[test]
fn context_literals_are_written_as_c_literals() {
    let (_temp, report) = run_context("10_literals");
    let source = fs::read_to_string(&report.sources[0]).unwrap();
    for literal in [
        "= 300;",
        "= 2.5;",
        "= 44;",
        "= 2147483648;",
        "= \"a\\\"b\\n\";",
    ] {
        assert!(source.contains(literal), "missing {literal:?}:\n{source}");
    }
}

#[test]
fn consumer_guards_are_repeated_in_wrappers() {
    let (_temp, report) = run_context_with(
        "02_interleaved_init_modify",
        |contexts| {
            for context in contexts {
                for call in context
                    .init_calls
                    .values_mut()
                    .chain(&mut context.modifying_calls)
                {
                    if call.name == "obj_modify" {
                        call.guard = "@R != 0".to_owned();
                    }
                    if call.name == "obj_create" {
                        call.guard = "@R == NULL".to_owned();
                    }
                }
            }
        },
        ContextGenerationOptions::default(),
    );
    assert!(report.guards_emitted >= 2);
    let sources = report
        .sources
        .iter()
        .map(|path| fs::read_to_string(path).unwrap())
        .collect::<Vec<_>>();
    assert!(sources
        .iter()
        .any(|source| source.contains("int futag_r1 = obj_modify(")));
    assert!(sources
        .iter()
        .any(|source| source.contains("if (futag_r1 != 0) {")));
    assert!(sources
        .iter()
        .any(|source| source.contains("if (a == NULL) {")));
}

#[test]
fn dropped_creator_result_is_released() {
    let (_temp, report) = run_context_with(
        "01_create_target",
        |contexts| {
            let call = serde_json::from_value(serde_json::json!({
                "args": [{"init_type": 0, "value": "o"}],
                "cfg_block_ID": 1,
                "col": 5,
                "file": "consumer.c",
                "line": 6,
                "name": "obj_create_from",
                "qname": "obj_create_from",
                "str_stmt": "obj_create_from(o)"
            }))
            .unwrap();
            contexts[0].modifying_calls.insert(0, call);
        },
        ContextGenerationOptions::default(),
    );
    assert_eq!(report.stats.generated, 1);
    let source = fs::read_to_string(&report.sources[0]).unwrap();
    assert!(
        source.contains("if (futag_r1) obj_destroy(futag_r1);"),
        "{source}"
    );
    assert_eq!(report.released_results.get("obj_destroy"), Some(&1));
}

#[test]
fn consumer_filters_are_applied_before_generation() {
    let (_temp, excluded) = run_context_with(
        "01_create_target",
        |contexts| {
            for context in contexts {
                for call in context
                    .init_calls
                    .values_mut()
                    .chain(&mut context.modifying_calls)
                {
                    call.file = "/src/lib/test/test_obj.c".to_owned();
                }
            }
        },
        ContextGenerationOptions {
            consumer_exclude: vec!["*/test/*".to_owned()],
            ..ContextGenerationOptions::default()
        },
    );
    assert_eq!(excluded.stats.filtered, excluded.stats.total);
    assert!(excluded.sources.is_empty());

    let (_temp, included) = run_context_with(
        "01_create_target",
        |contexts| {
            for context in contexts {
                for call in context
                    .init_calls
                    .values_mut()
                    .chain(&mut context.modifying_calls)
                {
                    call.file = "/src/lib/tools/main.c".to_owned();
                }
            }
        },
        ContextGenerationOptions {
            consumer_include: vec!["*/tools/*".to_owned()],
            consumer_exclude: vec!["*/test/*".to_owned()],
            ..ContextGenerationOptions::default()
        },
    );
    assert_eq!(included.stats.filtered, 0);
    assert_eq!(included.stats.generated, 1);
}

#[test]
fn context_sources_and_counters_match_upstream_golden() {
    for case in CASES {
        let (temp, report) = run_context(case);
        let actual_sources = report
            .sources
            .iter()
            .map(|path| {
                (
                    path.strip_prefix(temp.path()).unwrap().to_path_buf(),
                    fs::read_to_string(path).unwrap(),
                )
            })
            .collect::<BTreeMap<_, _>>();
        let expected: Value = serde_json::from_slice(
            &fs::read(
                fixtures()
                    .join("../../golden/context")
                    .join(format!("{case}.json")),
            )
            .unwrap(),
        )
        .unwrap();
        let expected_sources = expected["sources"].as_object().unwrap();
        assert_eq!(
            actual_sources.len(),
            expected_sources.len(),
            "source count in {case}"
        );
        for (path, source) in &actual_sources {
            let key = path.to_string_lossy().replace('\\', "/");
            assert_eq!(
                Some(source.as_str()),
                expected_sources.get(&key).and_then(Value::as_str),
                "source {key} in {case}"
            );
        }
        let actual_report = serde_json::json!({
            "stats": report.stats,
            "unbound_args": report.unbound_args,
            "dropped_calls": report.dropped_calls,
            "added_releases": report.added_releases,
            "kept_passed": report.kept_passed,
            "released_results": report.released_results,
            "guards_emitted": report.guards_emitted,
        });
        assert_eq!(actual_report, expected["report"], "counters in {case}");
    }
}
