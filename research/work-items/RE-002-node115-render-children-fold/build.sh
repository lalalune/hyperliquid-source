#!/bin/bash
# Two identical clean builds of the harness (rustc 1.95.0, thin LTO, 16 codegen units, jemalloc); objects kept with -C save-temps.
# Usage: build.sh [OUT]; then census.py --write OUT/a OUT/b.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/render-children-fold}")
rustc +1.95.0 -Vv
for d in a b; do
    rm -rf "$out/$d"
    CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$out/$d RUSTFLAGS="-C save-temps" cargo +1.95.0 build --quiet --release --offline --locked --manifest-path "$p/harness/Cargo.toml"
done
