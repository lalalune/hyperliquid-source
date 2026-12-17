#!/bin/bash
# Compile the probe; it is never run. Usage, from anywhere: build.sh OUTPUT_DIRECTORY
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
cd "$packet/probe"
rm -rf "$out"/target/release/deps/*{hl,node,base}-*
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$out/target" cargo +1.95.0 build --release --offline --locked
