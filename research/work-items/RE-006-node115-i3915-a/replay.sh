#!/bin/bash
set -eu
p=research/work-items/RE-006-node115-i3915-a
export CARGO_TARGET_DIR="$PWD/work/audit-build"
cargo +1.95.0 build --offline --locked -j2 --manifest-path "$p/Cargo.toml"
python3 -B "$p/compare.py"
