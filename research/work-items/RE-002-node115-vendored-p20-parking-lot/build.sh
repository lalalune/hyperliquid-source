#!/bin/bash
# Thin-LTO harness (harness/: parking_lot 0.12.3, parking_lot_core 0.9.12, smallvec 1.13.2 with union, jemalloc),
# overflow checks on, -C save-temps keeps the post-LTO objects that census.py reads.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/vendored-p20-parking-lot}")
rustc +1.95.0 -Vv
rm -rf "$out"; mkdir -p "$out"; cp -r "$p/harness/." "$out/"
cd "$out" && CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked
ls "$out"/target/release/deps/p20pl3-*.rcgu.o.rcgu.o | wc -l
