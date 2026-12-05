use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn function<'a>(analysis: &'a Value, name: &str) -> &'a Value {
    analysis["functions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|function| function["name"] == name)
        .unwrap()
}

fn add_second_creator(analysis: &mut Value) {
    let mut creator = function(analysis, "obj_create").clone();
    creator["name"] = "obj_new2".into();
    creator["qname"] = "obj_new2".into();
    creator["hash"] = "obj-new2".into();
    creator["contexts"] = Value::Array(Vec::new());
    analysis["functions"].as_array_mut().unwrap().push(creator);
}

fn prepare(root: &Path, analysis: &Value) {
    for directory in [".futag-analysis", ".futag-build", ".futag-install"] {
        fs::create_dir_all(root.join(directory)).unwrap();
    }
    fs::write(
        root.join(".futag-analysis/futag-analysis-result.json"),
        serde_json::to_vec_pretty(analysis).unwrap(),
    )
    .unwrap();
    fs::write(root.join(".futag-build/compile_commands.json"), "[]").unwrap();
}

fn run_python(root: &Path, internal_contexts: bool, target_type: &str) {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let package = manifest.parent().unwrap().join("futag-package");
    let script = r#"
import sys
from futag.generator import Generator
Generator(sys.argv[1], log_to_console=False, target_type=int(sys.argv[3])).gen_targets(internal_contexts=bool(int(sys.argv[2])))
"#;
    let status = Command::new("python3")
        .arg("-c")
        .arg(script)
        .arg(root)
        .arg(if internal_contexts { "1" } else { "0" })
        .arg(if target_type == "aflplusplus" {
            "1"
        } else {
            "0"
        })
        .env("PYTHONPATH", package.join("src"))
        .status()
        .unwrap();
    assert!(
        status.success(),
        "Python generator failed for {}",
        root.display()
    );
}

fn run_rust(root: &Path, internal_contexts: bool, target_type: &str) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_futag"));
    command
        .arg("generate")
        .arg("--library-root")
        .arg(root)
        .arg("--target-type")
        .arg(target_type);
    if internal_contexts {
        command.arg("--internal-contexts");
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "Rust generator failed for {}\nstdout: {}\nstderr: {}",
        root.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn collect_sources(root: &Path, directory: &Path, output: &mut BTreeMap<PathBuf, Vec<u8>>) {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_sources(root, &path, output);
        } else if path.extension().is_some_and(|extension| extension == "cpp") {
            output.insert(
                path.strip_prefix(root).unwrap().to_path_buf(),
                fs::read(path).unwrap(),
            );
        }
    }
}

fn sources(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut output = BTreeMap::new();
    collect_sources(root, &root.join(".futag-fuzz-drivers"), &mut output);
    output
}

fn report(root: &Path) -> Value {
    serde_json::from_slice(&fs::read(root.join(".futag-build/result-report.json")).unwrap())
        .unwrap()
}

fn assert_parity(edit: fn(&mut Value), internal_contexts: bool) {
    assert_parity_target(edit, internal_contexts, "libfuzzer");
}

fn assert_parity_target(edit: fn(&mut Value), internal_contexts: bool, target_type: &str) {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("futag-package/tests/fixtures/consumer_contexts/analysis.json");
    let mut analysis: Value = serde_json::from_slice(&fs::read(fixture).unwrap()).unwrap();
    edit(&mut analysis);
    assert_analysis_parity_target(&analysis, internal_contexts, target_type);
}

fn assert_analysis_parity(analysis: &Value, internal_contexts: bool) {
    assert_analysis_parity_target(analysis, internal_contexts, "libfuzzer");
}

fn assert_analysis_parity_target(analysis: &Value, internal_contexts: bool, target_type: &str) {
    let temp = tempfile::tempdir().unwrap();
    let python = temp.path().join("python");
    let rust = temp.path().join("rust");
    prepare(&python, analysis);
    prepare(&rust, analysis);
    run_python(&python, internal_contexts, target_type);
    run_rust(&rust, internal_contexts, target_type);

    let python_sources = sources(&python);
    let rust_sources = sources(&rust);
    let paths: std::collections::BTreeSet<_> = python_sources
        .keys()
        .chain(rust_sources.keys())
        .cloned()
        .collect();
    let differences: Vec<_> = paths
        .into_iter()
        .filter(|path| python_sources.get(path) != rust_sources.get(path))
        .collect();
    assert!(
        differences.is_empty(),
        "source differences (Python {}, Rust {}): {:?}",
        python_sources.len(),
        rust_sources.len(),
        differences
    );
    assert_eq!(report(&python), report(&rust));
}

#[test]
fn default_mode_matches_python() {
    assert_parity(|_| {}, false);
}

#[test]
fn aflplusplus_matches_python() {
    assert_parity_target(|_| {}, false, "aflplusplus");
}

#[test]
fn internal_contexts_match_python() {
    assert_parity(|_| {}, true);
}

#[test]
fn ambiguous_creator_matches_python() {
    assert_parity(add_second_creator, true);
}

#[test]
fn call_site_creator_matches_python() {
    fn edit(analysis: &mut Value) {
        add_second_creator(analysis);
        let site = serde_json::json!({
            "caller_func_hash": "caller-x",
            "caller_func_name": "x",
            "args_desc": []
        });
        for name in ["obj_target", "obj_new2"] {
            let index = analysis["functions"]
                .as_array()
                .unwrap()
                .iter()
                .position(|function| function["name"] == name)
                .unwrap();
            analysis["functions"][index]["contexts"] = Value::Array(vec![site.clone()]);
        }
    }
    assert_parity(edit, true);
}

#[test]
fn parser_result_matches_python() {
    fn edit(analysis: &mut Value) {
        let mut parser = function(analysis, "obj_configure").clone();
        parser["name"] = "obj_parse".into();
        parser["qname"] = "obj_parse".into();
        parser["hash"] = "obj-parse".into();
        parser["return_type"] = "obj_t *".into();
        parser["params"] = Value::Array(vec![
            function(analysis, "obj_configure")["params"][2].clone()
        ]);
        analysis["functions"].as_array_mut().unwrap().push(parser);
    }
    assert_parity(edit, true);
}

#[test]
fn format_parameter_matches_python() {
    fn edit(analysis: &mut Value) {
        let mut logger = function(analysis, "obj_configure").clone();
        logger["name"] = "obj_log".into();
        logger["qname"] = "obj_log".into();
        logger["hash"] = "obj-log".into();
        logger["params"][2]["param_name"] = "fmt".into();
        analysis["functions"].as_array_mut().unwrap().push(logger);
    }
    assert_parity(edit, true);
}

#[test]
fn bounded_index_matches_python() {
    fn edit(analysis: &mut Value) {
        let mut target = function(analysis, "obj_configure").clone();
        target["name"] = "obj_at".into();
        target["qname"] = "obj_at".into();
        target["hash"] = "obj-at".into();
        let object = function(analysis, "obj_configure")["params"][0].clone();
        let mut index = function(analysis, "obj_target")["params"][1].clone();
        index["param_name"] = "idx".into();
        let text = function(analysis, "obj_configure")["params"][2].clone();
        target["params"] = Value::Array(vec![object, index, text]);
        analysis["functions"].as_array_mut().unwrap().push(target);
    }
    assert_parity(edit, true);
}

#[test]
fn c_and_cxx_sample_matches_python() {
    let builtin = serde_json::json!({
        "gen_type": 0,
        "type_name": "int",
        "base_type_name": "int",
        "local_qualifier": "",
        "length": 0
    });
    let analysis = serde_json::json!({
        "functions": [
            {
                "name": "test_func",
                "qname": "test_func",
                "hash": "12345678",
                "is_simple": true,
                "func_type": 4,
                "access_type": 3,
                "storage_class": 0,
                "parent_hash": "",
                "return_type": {"type_name": "int"},
                "gen_return_type": [builtin],
                "params": [
                    {
                        "param_name": "buf",
                        "param_type": "const char *",
                        "param_usage": "UNKNOWN",
                        "gen_list": [{
                            "gen_type": 1,
                            "type_name": "const char *",
                            "base_type_name": "char *",
                            "local_qualifier": "const",
                            "length": 0
                        }]
                    },
                    {
                        "param_name": "size",
                        "param_type": "int",
                        "param_usage": "SIZE_FIELD",
                        "gen_list": [{
                            "gen_type": 0,
                            "type_name": "int",
                            "base_type_name": "int",
                            "local_qualifier": "",
                            "length": 0
                        }]
                    }
                ],
                "fuzz_it": true,
                "contexts": [],
                "location": {"file": "test.c", "line": "10", "directory": "/src", "fullpath": "/src/test.c"}
            },
            {
                "name": "MyClass",
                "qname": "MyClass",
                "hash": "default-constructor",
                "is_simple": true,
                "func_type": 2,
                "access_type": 0,
                "storage_class": 0,
                "parent_hash": "11111111",
                "return_type": {"type_name": "void"},
                "gen_return_type": [],
                "params": [],
                "fuzz_it": false,
                "contexts": [],
                "location": {"file": "myclass.cpp", "line": "5", "directory": "/src", "fullpath": "/src/myclass.cpp"}
            },
            {
                "name": "doWork",
                "qname": "MyClass::doWork",
                "hash": "87654321",
                "is_simple": true,
                "func_type": 0,
                "access_type": 0,
                "storage_class": 0,
                "parent_hash": "11111111",
                "return_type": {"type_name": "void"},
                "gen_return_type": [],
                "params": [{
                    "param_name": "value",
                    "param_type": "int",
                    "param_usage": "UNKNOWN",
                    "gen_list": [{
                        "gen_type": 0,
                        "type_name": "int",
                        "base_type_name": "int",
                        "local_qualifier": "",
                        "length": 0
                    }]
                }],
                "fuzz_it": true,
                "contexts": [],
                "location": {"file": "myclass.cpp", "line": "20", "directory": "/src", "fullpath": "/src/myclass.cpp"}
            }
        ],
        "records": [{
            "name": "MyClass",
            "qname": "MyClass",
            "hash": "11111111",
            "record_type": 0,
            "fields": []
        }],
        "compiled_files": [
            {"filename": "/src/test.c", "headers": ["\"test.h\""], "include_paths": ["/src"], "compiler_opts": ["-I/src"]},
            {"filename": "/src/myclass.cpp", "headers": ["\"myclass.h\""], "include_paths": ["/src"], "compiler_opts": ["-I/src", "-std=c++17"]}
        ]
    });
    assert_analysis_parity(&analysis, false);
}
