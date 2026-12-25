#!/bin/bash
# Compile the probe, which is never run. Usage, from anywhere: build.sh OUTPUT_DIRECTORY
# Needs the crates.io packages pinned in probe/Cargo.lock (cargo fetch, or a filled cargo cache).
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
rm -rf "$out"/release/deps/u128_vec_vec_opt-*
(cd "$packet/harness" && CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$out" cargo +1.95.0 build --release --locked)
