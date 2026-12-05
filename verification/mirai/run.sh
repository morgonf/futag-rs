#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
image=futag-mirai:1.1.12
docker build --network=host -t "$image" "$root/verification/mirai"
exec docker run --rm --network=host --user "$(id -u):$(id -g)" -e CARGO_HOME=/tmp/cargo -e CARGO_TARGET_DIR=/workspace/target/mirai -e MIRAI_FLAGS -e MIRAI_LOG -e CARGO_PROFILE_DEV_OVERFLOW_CHECKS -v "$root:/workspace:rw" -w /workspace "$image" "${@:-bash}"
