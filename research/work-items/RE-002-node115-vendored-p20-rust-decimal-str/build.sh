#!/bin/bash
# rust_decimal 1.36.0 from the locked crates.io set of RE-002-node115-vendor-census/build1, overflow checks on.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/vendored-p20-rdec}")
rustc +1.95.0 -Vv
rm -rf "$out"; mkdir -p "$out/src"; : > "$out/src/lib.rs"
cp "$root/research/work-items/RE-002-node115-vendor-census/build1/Cargo.toml" "$root/research/work-items/RE-002-node115-vendor-census/build1/Cargo.lock" "$out/"
cd "$out" && RUSTFLAGS="-C overflow-checks=yes" cargo +1.95.0 build --release --locked
ls "$out"/target/release/deps/librust_decimal-*.rlib
