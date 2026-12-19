#!/bin/bash
# Thin-LTO harness (harness/: revm-precompile 36.0.3 without c-kzg, revm-context-interface 19.0.3, jemalloc),
# overflow checks on, -C save-temps keeps the post-LTO objects that census.py reads.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/vendored-p20-revm}")
rustc +1.95.0 -Vv
rm -rf "$out"; mkdir -p "$out"; cp -r "$p/harness/." "$out/"
cd "$out" && CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked
ls "$out"/target/release/deps/p20rp-*.rcgu.o.rcgu.o | wc -l
