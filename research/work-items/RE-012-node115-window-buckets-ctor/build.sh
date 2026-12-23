#!/usr/bin/env bash
# Usage, from the repository root: build.sh OUTPUT_DIRECTORY. Compiles the probe, never runs it.
set -euo pipefail
p=research/work-items/RE-012-node115-window-buckets-ctor
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out" cargo +1.95.0 build --release --offline --locked --manifest-path "$p/Cargo.toml"
python3 -B "$p/compare.py" "$out/release/probe"
