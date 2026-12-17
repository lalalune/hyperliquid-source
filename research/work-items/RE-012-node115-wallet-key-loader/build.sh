#!/bin/bash
# Compile the probe with the release defaults. Run from anywhere: build.sh OUTPUT_DIRECTORY
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
mkdir -p "$out"
rm -rf "$out/probe" "$out"/target/release/deps/*hl-* "$out"/target/release/deps/node-* "$out"/target/release/deps/base-* "$out"/target/release/deps/ecore-* "$out"/target/release/deps/kk-*
cp -r "$packet/probe" "$out/probe"
# anyhow comes from the copy this repository already vendors.
cp -r "$packet/../../../src/node115-base/vendor/anyhow-1.0.86" "$out/probe/anyhow"
cd "$out/probe"
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$out/target" cargo +1.95.0 build --release --offline --locked
