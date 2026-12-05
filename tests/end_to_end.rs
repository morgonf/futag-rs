use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
#[ignore = "requires a built futag-llvm toolchain"]
fn generate_compile_and_run_c_target() {
    generate_compile_and_run_backend("memcpy");
}

#[test]
#[ignore = "requires a built futag-llvm toolchain"]
fn generate_compile_and_run_fdp_target() {
    generate_compile_and_run_backend("fdp");
}

fn generate_compile_and_run_backend(backend: &str) {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let futag_llvm = std::env::var_os("FUTAG_LLVM")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.parent().unwrap().join("futag-llvm"));
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::write(
        root.join("library.h"),
        "#ifndef LIBRARY_H\n#define LIBRARY_H\nint test_func(const char *buf, int size);\n#endif\n",
    )
    .unwrap();
    fs::write(
        root.join("library.c"),
        "#include \"library.h\"\nint test_func(const char *buf, int size) { if (size < 1) return 0; return (unsigned char)buf[0] + size; }\n",
    )
    .unwrap();
    let clang = futag_llvm.join("bin/clang");
    let object = root.join("library.o");
    run(Command::new(&clang)
        .arg("-c")
        .arg(root.join("library.c"))
        .arg("-o")
        .arg(&object));
    let archive = root.join("liblibrary.a");
    run(Command::new("ar").arg("rcs").arg(&archive).arg(&object));

    for directory in [".futag-analysis", ".futag-build", ".futag-install"] {
        fs::create_dir_all(root.join(directory)).unwrap();
    }
    let source = root.join("library.c").to_string_lossy().into_owned();
    let analysis = serde_json::json!({
        "functions": [{
            "name": "test_func",
            "qname": "test_func",
            "hash": "12345678",
            "is_simple": true,
            "func_type": 4,
            "access_type": 3,
            "storage_class": 0,
            "parent_hash": "",
            "return_type": "int",
            "gen_return_type": [{
                "gen_type": 0,
                "type_name": "int",
                "base_type_name": "int",
                "local_qualifier": "",
                "length": 0
            }],
            "params": [
                {
                    "param_name": "buf",
                    "param_type": "const char *",
                    "param_usage": "C_STRING",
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
            "location": {"file": "library.c", "line": "2", "directory": root, "fullpath": source}
        }],
        "compiled_files": [{
            "filename": source,
            "headers": ["\"library.h\""],
            "include_paths": [root],
            "compiler_opts": format!("-I{}", root.display())
        }]
    });
    fs::write(
        root.join(".futag-analysis/futag-analysis-result.json"),
        serde_json::to_vec_pretty(&analysis).unwrap(),
    )
    .unwrap();
    let compile_commands = serde_json::json!([{
        "directory": root,
        "command": format!("clang -I{} -c {}", root.display(), source),
        "file": source
    }]);
    fs::write(
        root.join(".futag-build/compile_commands.json"),
        serde_json::to_vec(&compile_commands).unwrap(),
    )
    .unwrap();

    let binary = env!("CARGO_BIN_EXE_futag");
    run(Command::new(binary)
        .arg("generate")
        .arg("--library-root")
        .arg(root)
        .arg("--backend")
        .arg(backend));
    let output = Command::new(binary)
        .arg("compile")
        .arg("--library-root")
        .arg(root)
        .arg("--futag-llvm")
        .arg(&futag_llvm)
        .arg("--workers")
        .arg("1")
        .arg("--keep-failed")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "compile failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["generated_targets"], 1);
    let mut error_files = Vec::new();
    collect_with_extension(&root.join(".futag-fuzz-drivers"), "err", &mut error_files);
    let errors = error_files
        .iter()
        .map(|path| fs::read_to_string(path).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(report["compiled_targets"], 1, "compiler errors:\n{errors}");
    assert_eq!(report["failed_targets"], 0);

    let mut binaries = Vec::new();
    collect_with_extension(
        &root.join("futag-fuzz-drivers/succeeded"),
        "out",
        &mut binaries,
    );
    assert_eq!(binaries.len(), 1);
    let input = root.join("input.bin");
    fs::write(&input, [4, 1, 0, 0, 0]).unwrap();
    run(Command::new(&binaries[0]).arg(&input));
}

#[test]
#[ignore = "requires a built futag-llvm toolchain"]
fn generate_compile_and_run_context_target() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let futag_llvm = std::env::var_os("FUTAG_LLVM")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.parent().unwrap().join("futag-llvm"));
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let fixtures = manifest.join("tests/fixtures/consumer_contexts");
    let header = fs::read_to_string(fixtures.join("library.h"))
        .unwrap()
        .replace(
            "#ifdef __cplusplus\nint process(obj_t *o, int a);\nint process(obj_t *o, int a, int b);\n#endif\n",
            "",
        );
    fs::write(root.join("library.h"), header).unwrap();
    fs::copy(fixtures.join("library.c"), root.join("library.c")).unwrap();
    let clang = futag_llvm.join("bin/clang");
    let object = root.join("library.o");
    run(Command::new(&clang)
        .arg("-I")
        .arg(root)
        .arg("-c")
        .arg(root.join("library.c"))
        .arg("-o")
        .arg(&object));
    let archive = root.join("liblibrary.a");
    run(Command::new("ar").arg("rcs").arg(&archive).arg(&object));

    for directory in [
        ".futag-analysis",
        ".futag-build",
        ".futag-install",
        ".futag-consumer",
    ] {
        fs::create_dir_all(root.join(directory)).unwrap();
    }
    let analysis = fs::read_to_string(fixtures.join("analysis.json"))
        .unwrap()
        .replace("/src", &root.to_string_lossy());
    fs::write(
        root.join(".futag-analysis/futag-analysis-result.json"),
        analysis,
    )
    .unwrap();
    fs::copy(
        fixtures.join("cases/01_create_target/futag-contexts.json"),
        root.join(".futag-consumer/futag-contexts.json"),
    )
    .unwrap();
    let source = root.join("library.c").to_string_lossy().into_owned();
    let compile_commands = serde_json::json!([{
        "directory": root,
        "command": format!("clang -I{} -c {}", root.display(), source),
        "file": source
    }]);
    fs::write(
        root.join(".futag-build/compile_commands.json"),
        serde_json::to_vec(&compile_commands).unwrap(),
    )
    .unwrap();

    let binary = env!("CARGO_BIN_EXE_futag");
    let output = Command::new(binary)
        .arg("context")
        .arg("--library-root")
        .arg(root)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "context generation failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["stats"]["generated"], 1);

    let output = Command::new(binary)
        .arg("compile")
        .arg("--library-root")
        .arg(root)
        .arg("--output")
        .arg("futag-context-fuzz-drivers")
        .arg("--futag-llvm")
        .arg(&futag_llvm)
        .arg("--workers")
        .arg("1")
        .arg("--keep-failed")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "compile failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["generated_targets"], 1);
    let mut error_files = Vec::new();
    collect_with_extension(
        &root.join(".futag-context-fuzz-drivers"),
        "err",
        &mut error_files,
    );
    let errors = error_files
        .iter()
        .map(|path| fs::read_to_string(path).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(report["compiled_targets"], 1, "compiler errors:\n{errors}");
    assert_eq!(report["failed_targets"], 0);

    let mut binaries = Vec::new();
    collect_with_extension(
        &root.join("futag-context-fuzz-drivers/succeeded"),
        "out",
        &mut binaries,
    );
    assert_eq!(binaries.len(), 1);
    let input = root.join("input.bin");
    fs::write(&input, [4, 1, 0, 0, 0]).unwrap();
    run(Command::new(&binaries[0]).arg(&input));
}

fn run(command: &mut Command) {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "command failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn collect_with_extension(root: &Path, extension: &str, output: &mut Vec<PathBuf>) {
    if !root.exists() {
        return;
    }
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_with_extension(&path, extension, output);
        } else if path.extension().is_some_and(|value| value == extension) {
            output.push(path);
        }
    }
}
