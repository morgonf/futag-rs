#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
results="$root/verification/results"
mkdir -p "$results"
status="$results/status.tsv"
printf 'step\texit_code\n' > "$status"
overall=0

run_step() {
    local name=$1
    shift
    printf 'Running %s\n' "$name"
    set +e
    "$@" > "$results/$name.log" 2>&1
    local code=$?
    set -e
    printf '%s\t%s\n' "$name" "$code" >> "$status"
    if [ "$code" -ne 0 ]; then
        overall=1
        tail -40 "$results/$name.log"
    fi
}

run_step nightly-check "$root/verification/mirai/run.sh" cargo +nightly-2025-01-10 check --locked --all-targets --all-features
run_step corpus-check "$root/verification/mirai/run.sh" cargo +nightly-2025-01-10 check --manifest-path verification/mirai-corpus/Cargo.toml --all-targets --all-features
run_step corpus-library env CARGO_PROFILE_DEV_OVERFLOW_CHECKS=true MIRAI_FLAGS=--diag=library "$root/verification/mirai/run.sh" cargo +nightly-2025-01-10 mirai --manifest-path verification/mirai-corpus/Cargo.toml --locked --all-features --lib
run_step corpus-constant-time env CARGO_PROFILE_DEV_OVERFLOW_CHECKS=true MIRAI_FLAGS='--diag=library --constant_time ConstantTimeTaintKind' "$root/verification/mirai/run.sh" cargo +nightly-2025-01-10 mirai --manifest-path verification/mirai-corpus/Cargo.toml --locked --all-features --lib
run_step futag-library env CARGO_PROFILE_DEV_OVERFLOW_CHECKS=true MIRAI_FLAGS=--diag=library "$root/verification/mirai/run.sh" cargo +nightly-2025-01-10 mirai --locked --all-features --lib
run_step futag-bin env CARGO_PROFILE_DEV_OVERFLOW_CHECKS=true MIRAI_FLAGS=--diag=library "$root/verification/mirai/run.sh" cargo +nightly-2025-01-10 mirai --locked --all-features --bin futag
run_step futag-tests env MIRAI_FLAGS=--diag=library "$root/verification/mirai/run.sh" cargo +nightly-2025-01-10 mirai --locked --all-features --tests

cat "$status"
exit "$overall"
