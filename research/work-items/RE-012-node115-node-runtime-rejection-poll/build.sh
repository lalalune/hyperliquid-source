#!/bin/bash
# Compile the probe of the rejection task packet with its larger encoder module; it is never run.
# Usage, from anywhere: build.sh OUTPUT_DIRECTORY
set -euo pipefail
probe=$(realpath "$(dirname "$0")/../RE-012-node115-node-runtime-rejection-task/probe")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
rm -rf "$out"/target/release/deps/*{hl,node,base}-*
cd "$probe"
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$out/target" cargo +1.95.0 build --release --offline --locked \
    --features hl/encoders --config "profile.release.package.node.codegen-units=3"
