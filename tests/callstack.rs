use futag::generator::{CallstackTarget, Generator, GeneratorConfig};
use std::fs;
use std::path::Path;
use std::process::Command;

fn callstack_json(path: &Path) {
    fs::write(
        path,
        serde_json::to_vec(&serde_json::json!({
            "function_qualified_name": "obj_target",
            "location": "/src/consumer.c:20",
            "callstack": [[
                {"function_name": "obj_create", "location": "/src/library.c:8"},
                {"function_name": "obj_target", "location": "/src/library.c:23"}
            ]]
        }))
        .unwrap(),
    )
    .unwrap();
}

fn prepare(root: &Path) {
    for directory in [".futag-analysis", ".futag-build", ".futag-install"] {
        fs::create_dir_all(root.join(directory)).unwrap();
    }
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/consumer_analysis.json"),
        root.join(".futag-analysis/futag-analysis-result.json"),
    )
    .unwrap();
    fs::write(root.join(".futag-build/compile_commands.json"), "[]").unwrap();
}

#[test]
fn natch_callstack_is_loaded_and_generated() {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("callstack.json");
    callstack_json(&input);
    let target = CallstackTarget::load(&input).unwrap();
    assert_eq!(target.name, "obj_target");
    assert_eq!(target.qname, "obj_target");
    assert_eq!(target.location.file, "consumer.c");
    assert_eq!(target.location.line, "20");
    assert_eq!(target.callstack[0].len(), 2);
    assert_eq!(target.callstack[0][0].location.file, "library.c");

    prepare(temp.path());
    let mut generator = Generator::new(GeneratorConfig::new(temp.path())).unwrap();
    generator.configure_callstack(false, 1);
    let _ = generator.gen_targets_from_callstack(&target.qname).unwrap();
    assert!(generator.has_generated_targets());
    let source = generator
        .tmp_output_path
        .join("obj_target/obj_target.1/obj_target.1.cpp");
    assert!(source.exists());
}

#[test]
fn callstack_cli_generates_target_without_build() {
    let temp = tempfile::tempdir().unwrap();
    prepare(temp.path());
    let input = temp.path().join("callstack.json");
    callstack_json(&input);
    let output = Command::new(env!("CARGO_BIN_EXE_futag"))
        .arg("callstack")
        .arg("--library-root")
        .arg(temp.path())
        .arg("--callstack")
        .arg(&input)
        .arg("--max-wrappers")
        .arg("1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["target"]["qname"], "obj_target");
    assert_eq!(report["generated"], true);
    assert!(temp
        .path()
        .join(".futag-fuzz-drivers/obj_target/obj_target.1/obj_target.1.cpp")
        .exists());
}
