#!/usr/bin/env bash
# Build the probe with rustc 1.95.0 (one codegen unit for the bin crate, as RE-009-node115-archive-index).
# Usage: build.sh OUT_DIR (prints the deps directory match.py reads). The probe is linked with unresolved
# RocksDB symbols (bindings-only librocksdb-sys stand-in) and is never run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
rm -f "$out"/release/deps/*.o
touch "$here/probe.rs"
RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all" LIBCLANG_PATH=${LIBCLANG_PATH:-/usr/lib/llvm-18/lib} CARGO_TARGET_DIR=$out cargo +1.95.0 rustc --offline --locked --release --manifest-path "$here/Cargo.toml" -- -Ccodegen-units=1 >&2
echo "$out/release/deps"
