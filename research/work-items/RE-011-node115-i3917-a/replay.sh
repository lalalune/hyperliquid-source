#!/bin/bash
set -eu
p=research/work-items/RE-011-node115-i3917-a
export CARGO_TARGET_DIR="$PWD/work/i3917-a"
cargo +1.95.0 build --offline --locked -j2 --manifest-path "$p/Cargo.toml"
python3 -B "$p/compare.py" "$CARGO_TARGET_DIR/debug/delay"
