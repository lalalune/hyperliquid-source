#!/usr/bin/env bash
set -euo pipefail
v=research/work-items/RE-009-node115-checkpoint-home-selection
t=${1:-$(mktemp -d "$PWD/work/markers.XXXXXXXX")}
export CARGO_TARGET_DIR="$t" RUSTFLAGS="-C save-temps"
cargo +1.95.0 build --release --offline --locked --manifest-path "$v/Cargo.toml"
dir=$(mktemp -d "$t/tree.XXXXXXXX")
"$t/release/probe" "$dir"
python3 -B "$v/verify_selection.py" "$t/release/deps"
