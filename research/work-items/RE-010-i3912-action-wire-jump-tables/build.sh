#!/usr/bin/env bash
# The u2 release build from RE-002-node115-deps-wave-deployments. Do not run its binary.
set -euo pipefail
out=${1:?new directory under work}
mkdir "$out"
p=research/work-items/RE-002-node115-deps-wave-deployments
RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=2 \
    CARGO_TARGET_DIR="$PWD/$out" cargo +1.95.0 build --release --offline --locked --manifest-path "$p/Cargo.toml"
python3 -B "$(dirname "$0")/verify.py" --objects "$out/release/deps"
