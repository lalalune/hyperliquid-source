#!/bin/bash
# Two identical builds of the harness (rustc 1.95.0, thin LTO, hl_i3908_p02a_l1 at 5 codegen units, jemalloc).
# Usage: build.sh [OUT]; objects are kept with -C save-temps for census.py --write OUT/a OUT/b.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/reduce-only-sweep-collect}")
rustc +1.95.0 -Vv
for d in a b; do
    rm -rf "$out/$d"
    CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$out/$d RUSTFLAGS="-C save-temps" cargo +1.95.0 build --quiet --release         --target x86_64-unknown-linux-gnu --offline --locked --manifest-path "$p/harness/Cargo.toml"
done
