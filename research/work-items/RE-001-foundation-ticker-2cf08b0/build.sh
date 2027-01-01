#!/usr/bin/env bash
set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || { [ "$#" -eq 2 ] && [ "$2" != --cached ]; }; then
    echo "usage: $0 <arg1> [--cached]" >&2
    exit 2
fi
p=$(dirname "$0")
root=$1
base=research/work-items/RE-001-node115-foundation
if [[ ${2:-} != --cached ]]; then
    CARGO_TARGET_DIR="$root/tokio" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 \
        cargo +1.95.0 build --release --offline --locked -j4 --manifest-path "$base-blocking/Cargo.toml"
    CARGO_TARGET_DIR="$root/alloc" cargo +1.95.0 build --release --offline --locked -j4 \
        --manifest-path "$base-occurrences/Cargo.toml"
    CARGO_TARGET_DIR="$root/fut" cargo +1.95.0 build --release --offline --locked -j4 \
        --manifest-path "$base-worker/Cargo.toml" -p futures-util
fi
d=$root/alloc/release/deps
t=$root/tokio/release/deps
f=$root/fut/release/deps
out=$root/ticker
mkdir -p "$out"
sed 's|^//!|//|' src/node115-base/src/scheduled.rs > "$out/scheduled.rs"
cp "$p/driver.rs" "$out/driver.rs"
rustc +1.95.0 --crate-name sched --edition=2024 -C opt-level=3 -C overflow-checks=yes \
    -C relocation-model=pie -C codegen-units=8 -C lto=thin -C llvm-args=-import-instr-limit=20 \
    -C save-temps --out-dir "$out" --remap-path-prefix "$out=timer" \
    -L "dependency=$d" -L "dependency=$t" -L "dependency=$f" \
    --extern "pin_project_lite=$(echo "$f"/libpin_project_lite-*.rlib)" \
    --extern "tokio=$(echo "$t"/libtokio-*.rlib)" \
    --extern "futures_util=$(echo "$f"/libfutures_util-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$out/driver.rs"
