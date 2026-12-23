#!/usr/bin/env bash
# Build the probe with rustc 1.95.0 (cargo's default codegen-unit split, thin LTO, overflow checks; see Cargo.toml).
# Usage: build.sh OUT_DIR [FEATURES] (prints the deps directory match.py reads). FEATURES=order/int-head builds the
# control. The bin is linked with the jemalloc symbols unresolved (ignore-all) and is never run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
rm -f "$out"/release/deps/*.o
touch "$here/clones/src/lib.rs" "$here/order/src/lib.rs"
RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all" CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$out cargo +1.95.0 build --offline --locked --release --manifest-path "$here/Cargo.toml" --features "${2:-}" >&2
echo "$out/release/deps"
