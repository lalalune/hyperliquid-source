#!/usr/bin/env bash
# Build the probe with rustc 1.95.0. Usage: build.sh OUT_DIR (prints the deps directory match.py reads).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
rm -f "$out"/release/deps/*.o
touch "$here/src/main.rs"
RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all ${EXTRA_RUSTFLAGS:-}" LIBCLANG_PATH=${LIBCLANG_PATH:-/usr/lib/llvm-18/lib} CARGO_TARGET_DIR=$out cargo +1.95.0 build --locked --release --manifest-path "$here/Cargo.toml" >&2
echo "$out/release/deps"
