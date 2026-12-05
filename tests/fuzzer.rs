use futag::fuzzer::{natch_corpus, Fuzzer, FuzzerConfig};
use futag::toolchain::ToolchainConfig;
use std::fs;
use std::path::PathBuf;

#[test]
fn crash_log_becomes_structured_backtrace() {
    let temp = tempfile::tempdir().unwrap();
    let log = temp.path().join("crash.log");
    fs::write(
        &log,
        "==123==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x123\n\
#0 0xabc in target /src/target.c:42:7\n\
#1 0xdef in main /src/main.c:10:2\n\
\n\
SUMMARY: AddressSanitizer: heap-buffer-overflow\n\
Running: /tmp/crash-1\n",
    )
    .unwrap();
    let (backtrace, artifact) = Fuzzer::parse_crash_log(&log).unwrap();
    let backtrace = backtrace.unwrap();
    assert_eq!(backtrace.warn_class, "AddressSanitizer");
    assert_eq!(backtrace.crash_file, "/src/target.c");
    assert_eq!(backtrace.crash_line, "42");
    assert_eq!(backtrace.role_traces[0].stack.len(), 2);
    assert_eq!(backtrace.role_traces[0].stack[0].function, "main");
    assert_eq!(artifact, "/tmp/crash-1");
}

#[test]
fn missing_succeeded_is_reported_without_error() {
    let temp = tempfile::tempdir().unwrap();
    let mut fuzzer = Fuzzer::new(FuzzerConfig::new(
        temp.path(),
        ToolchainConfig::for_generation_only(),
    ))
    .unwrap();
    let report = fuzzer.fuzz("").unwrap();
    assert_eq!(report.targets, 0);
    assert_eq!(report.errors.len(), 1);
    assert!(report.errors[0].contains("succeeded"));
}

#[test]
fn empty_succeeded_completes() {
    let temp = tempfile::tempdir().unwrap();
    fs::create_dir(temp.path().join("succeeded")).unwrap();
    let mut fuzzer = Fuzzer::new(FuzzerConfig::new(
        temp.path(),
        ToolchainConfig::for_generation_only(),
    ))
    .unwrap();
    let report = fuzzer.fuzz("").unwrap();
    assert!(report.errors.is_empty());
    assert_eq!(report.targets, 0);
}

#[test]
fn natch_corpus_path_matches_upstream_layout() {
    let target =
        PathBuf::from("/tmp/futag-fuzz-drivers/succeeded/function/function.1/function.1.out");
    assert_eq!(
        natch_corpus(&target),
        Some(PathBuf::from(
            "/tmp/futag-fuzz-drivers/Natch_corpus/function"
        ))
    );
}
