#!/usr/bin/env bash
# Build the probe workspace into TARGET_DIR with rustc 1.95.0 and the locked crates (offline).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: build.sh TARGET_DIR}
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$here/crate"
RUSTC_WRAPPER="$here/crate/rustc-wrap.sh" CARGO_INCREMENTAL=0 RUSTFLAGS=-Csave-temps \
    cargo +1.95.0 build --release --offline --locked --target-dir "$out"
