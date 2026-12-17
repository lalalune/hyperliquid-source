#!/bin/bash
# Compile the probe with the release defaults. Run from anywhere: build.sh OUTPUT_DIRECTORY
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
mkdir -p "$out"
rm -rf "$out/probe" "$out"/target/release/deps/*{hl,node,base}-*
cp -r "$packet/probe" "$out/probe"
# The dependencies come from the copies this repository already vendors.
cp -r "$packet/../../../src/node115-base/vendor/chrono-0.4.38" "$out/probe/chrono"
cp -r "$packet/../../../src/node-runtime/vendor" "$out/probe/vendor"
cd "$out/probe"
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$out/target" cargo +1.95.0 build --release --offline --locked
