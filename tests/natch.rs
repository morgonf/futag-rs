use futag::generator::{GeneratorConfig, NatchGenerator};
use std::fs;
use std::path::{Path, PathBuf};

fn prepare(root: &Path) {
    for directory in [".futag-analysis", ".futag-build", ".futag-install"] {
        fs::create_dir_all(root.join(directory)).unwrap();
    }
    let fixture =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/consumer_analysis.json");
    fs::copy(
        fixture,
        root.join(".futag-analysis/futag-analysis-result.json"),
    )
    .unwrap();
    fs::write(root.join(".futag-build/compile_commands.json"), "[]").unwrap();
}

#[test]
fn natch_json_creates_big_endian_corpus_and_targets() {
    let temp = tempfile::tempdir().unwrap();
    prepare(temp.path());
    let natch = temp.path().join("natch.json");
    fs::write(
        &natch,
        serde_json::to_vec(&serde_json::json!([{
            "Function name": "obj_target",
            "Arguments": [
                {"Type": "obj_t *", "Value": 0},
                {"Type": "const char *", "Value": "abc"},
                {"Type": "size_t", "Value": 3}
            ]
        }]))
        .unwrap(),
    )
    .unwrap();
    let mut generator = NatchGenerator::new(GeneratorConfig::new(temp.path()), &natch).unwrap();
    generator.parse_values().unwrap();
    assert_eq!(generator.target_functions.len(), 1);
    assert_eq!(generator.target_functions[0].name, "obj_target");
    let blob = fs::read(generator.natch_corpus_path.join("obj_target/blob0")).unwrap();
    let mut expected = vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, b'a', b'b', b'c'];
    expected.extend(3u64.to_be_bytes());
    assert_eq!(blob, expected);
    assert_eq!(blob, include_bytes!("golden/natch_obj_target_blob0"));

    let report = generator.gen_targets(false, 3).unwrap();
    assert_eq!(report.c_generated_functions, ["obj_target"]);
    let mut sources = Vec::new();
    collect_cpp(&generator.generator.tmp_output_path, &mut sources);
    assert_eq!(sources.len(), 2);
    let source = fs::read_to_string(
        generator
            .generator
            .tmp_output_path
            .join("obj_target/obj_target.1/obj_target.1.cpp"),
    )
    .unwrap();
    assert!(source.contains("size_t Fuzz_Size_remain = Fuzz_Size;;"));
    assert!(source.contains("futag_str_size"));
    assert!(!source.contains("FuzzedDataProvider"));
    assert_eq!(source, include_str!("golden/natch_obj_target.cpp"));
    let _ = generator.gen_targets_from_callstack("obj_target").unwrap();
    assert!(generator.gen_targets_from_callstack("missing").is_err());
}

fn collect_cpp(root: &Path, output: &mut Vec<PathBuf>) {
    if !root.exists() {
        return;
    }
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_cpp(&path, output);
        } else if path.extension().is_some_and(|extension| extension == "cpp") {
            output.push(path);
        }
    }
}

#[test]
fn empty_natch_json_is_rejected() {
    let temp = tempfile::tempdir().unwrap();
    prepare(temp.path());
    let natch = temp.path().join("natch.json");
    fs::write(&natch, "[]").unwrap();
    let mut generator = NatchGenerator::new(GeneratorConfig::new(temp.path()), &natch).unwrap();
    assert!(generator.parse_values().is_err());
}
