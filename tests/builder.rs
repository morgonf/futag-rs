use futag::builder::{Builder, BuilderConfig, ConsumerBuilder, ConsumerBuilderConfig};
use futag::toolchain::ToolchainConfig;
use serde_json::Value;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

fn builder(root: &Path) -> Builder {
    Builder::new(BuilderConfig::new(
        root,
        ToolchainConfig::for_generation_only(),
    ))
    .unwrap()
}

fn fake_toolchain(root: &Path) -> ToolchainConfig {
    let package = root.join("futag-llvm");
    let bin = package.join("bin");
    fs::create_dir_all(&bin).unwrap();
    for tool in [
        "clang",
        "clang++",
        "llvm-config",
        "scan-build",
        "intercept-build",
    ] {
        let path = bin.join(tool);
        fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    ToolchainConfig::from_futag_llvm(&package).unwrap()
}

#[test]
fn default_builder_flags_instrument_library() {
    let temp = tempfile::tempdir().unwrap();
    let builder = builder(temp.path());
    assert!(builder.flags.contains("fuzzer-no-link"));
    assert!(builder.flags.contains("-fsanitize=address"));
}

#[test]
fn explicit_builder_flags_are_preserved() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = BuilderConfig::new(temp.path(), ToolchainConfig::for_generation_only());
    config.flags = "-O1".to_owned();
    let builder = Builder::new(config).unwrap();
    assert_eq!(builder.flags, "-O1");
}

#[test]
fn failed_steps_are_written_to_build_status() {
    let temp = tempfile::tempdir().unwrap();
    let mut builder = builder(temp.path());
    builder.build_status.insert("configure".to_owned(), 0);
    builder.build_status.insert("build".to_owned(), 1);
    builder.build_status.insert("install".to_owned(), 0);
    assert!(!builder.finish_build().unwrap());
    let status: Value = serde_json::from_slice(
        &fs::read(temp.path().join(".futag-analysis/build-status.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(status["ok"], false);
    assert_eq!(status["failed"], serde_json::json!(["build"]));
    assert_eq!(status["steps"]["configure"], 0);
    assert_eq!(status["steps"]["build"], 1);
}

fn write_json(path: impl AsRef<Path>, value: Value) {
    let path = path.as_ref();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, serde_json::to_vec(&value).unwrap()).unwrap();
}

fn analysis_fixture(root: &Path) {
    let source = root.join("library.c");
    fs::write(
        &source,
        "#include \"library.h\"\nint target(const char *data) { return data != 0; }\n",
    )
    .unwrap();
    fs::write(root.join("library.h"), "int target(const char *data);\n").unwrap();
    let declaration = serde_json::json!({
        "hash-1": {
            "name": "target",
            "qname": "target",
            "hash": "hash-1",
            "is_simple": true,
            "func_type": 4,
            "access_type": 3,
            "storage_class": 0,
            "parent_hash": "",
            "return_type": "int",
            "gen_return_type": [],
            "params": [{"param_name": "data", "param_type": "const char *", "gen_list": []}],
            "fuzz_it": true,
            "location": format!("{}:2", source.display()),
            "call_contexts": []
        }
    });
    write_json(
        root.join(".futag-analysis/.declaration-library.futag-analyzer.json"),
        declaration,
    );
    let call = serde_json::json!({
        "target_func_hash": "hash-1",
        "target_func_loc": "library.c:2",
        "target_func_name": "target",
        "args_desc": []
    });
    write_json(
        root.join(".futag-analysis/.context-library.futag-analyzer.json"),
        serde_json::json!({
            "hash-1": {"call_contexts": [call.clone(), call.clone()]}
        }),
    );
    write_json(
        root.join(".futag-analysis/.types-info-library.futag-analyzer.json"),
        serde_json::json!({
            "enums": [{"name": "mode", "qname": "mode", "hash": "enum-1", "enum_values": []}],
            "records": [{"name": "obj", "qname": "obj", "fields": []}],
            "typedefs": [{"name": "obj_t", "qname": "obj_t"}]
        }),
    );
    write_json(
        root.join(".futag-analysis/.file-info-library.futag-analyzer.json"),
        serde_json::json!({
            "file": source,
            "includes": ["library.h"],
            "compiler_opts": "-I/src"
        }),
    );
}

#[test]
fn analyzer_json_is_merged_for_generator_and_consumer() {
    let temp = tempfile::tempdir().unwrap();
    fs::create_dir_all(temp.path().join(".futag-analysis")).unwrap();
    analysis_fixture(temp.path());
    let builder = builder(temp.path());
    let report = builder.analyze().unwrap();
    assert_eq!(report.functions, 1);
    assert_eq!(report.enums, 1);
    assert_eq!(report.records, 1);
    assert_eq!(report.typedefs, 1);
    assert_eq!(report.compiled_files, 1);
    let result: Value = serde_json::from_slice(&fs::read(report.analysis_file).unwrap()).unwrap();
    assert_eq!(result["functions"][0]["name"], "target");
    assert_eq!(
        result["functions"][0]["contexts"].as_array().unwrap().len(),
        2
    );
    assert_eq!(result["functions"][0]["location"]["file"], "library.c");
    assert_eq!(
        result["compiled_files"][0]["headers"],
        serde_json::json!(["\"library.h\""])
    );
    let consumer: Value = serde_json::from_slice(&fs::read(report.consumer_file).unwrap()).unwrap();
    assert!(consumer["functions"][0].get("contexts").is_none());
    assert!(consumer.get("compiled_files").is_none());
}

#[test]
fn consumer_analyzer_json_is_collected() {
    let temp = tempfile::tempdir().unwrap();
    let library = temp.path().join("library");
    let consumer = temp.path().join("consumer");
    fs::create_dir_all(&library).unwrap();
    fs::create_dir_all(&consumer).unwrap();
    write_json(
        library.join(".futag-analysis/futag-4consumer.json"),
        serde_json::json!({"functions": []}),
    );
    write_json(
        library.join(".futag-consumer/_consumer.json"),
        serde_json::json!({"cfg_blocks": [1], "init_calls": {}, "modifying_calls": []}),
    );
    let builder = ConsumerBuilder::new(ConsumerBuilderConfig::new(
        &library,
        &consumer,
        ToolchainConfig::for_generation_only(),
    ))
    .unwrap();
    let output = builder.analyze().unwrap();
    let contexts: Value = serde_json::from_slice(&fs::read(output).unwrap()).unwrap();
    assert_eq!(contexts.as_array().unwrap().len(), 1);
}

#[test]
fn missing_consumer_database_is_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let library = temp.path().join("library");
    let consumer = temp.path().join("consumer");
    fs::create_dir_all(&library).unwrap();
    fs::create_dir_all(&consumer).unwrap();
    let result = ConsumerBuilder::new(ConsumerBuilderConfig::new(
        &library,
        &consumer,
        ToolchainConfig::for_generation_only(),
    ));
    assert!(result.is_err());
}

#[test]
fn makefile_builder_runs_steps_and_writes_success() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("library");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("Makefile"),
        "all:\n\t@true\nclean:\n\t@true\ninstall:\n\t@true\n",
    )
    .unwrap();
    let mut config = BuilderConfig::new(&root, fake_toolchain(temp.path()));
    config.intercept = false;
    config.processes = 1;
    let mut builder = Builder::new(config).unwrap();
    assert!(builder.auto_build().unwrap());
    assert_eq!(builder.build_status.get("analysis"), Some(&0));
    assert_eq!(builder.build_status.get("build"), Some(&0));
    assert_eq!(builder.build_status.get("install"), Some(&0));
    let status: Value =
        serde_json::from_slice(&fs::read(root.join(".futag-analysis/build-status.json")).unwrap())
            .unwrap();
    assert_eq!(status["ok"], true);
}

#[test]
fn analyze_cli_writes_analysis_files() {
    let temp = tempfile::tempdir().unwrap();
    analysis_fixture(temp.path());
    let output = Command::new(env!("CARGO_BIN_EXE_futag"))
        .arg("analyze")
        .arg("--library-root")
        .arg(temp.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["functions"], 1);
    assert!(temp
        .path()
        .join(".futag-analysis/futag-analysis-result.json")
        .exists());
    assert!(temp
        .path()
        .join(".futag-analysis/futag-4consumer.json")
        .exists());
}
