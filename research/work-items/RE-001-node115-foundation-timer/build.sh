#!/usr/bin/env bash
set -eu
out=$1
d=$2
t=$3
mkdir -p "$out"
cp research/work-items/RE-001-node115-foundation-timer/driver.rs "$out/"
# Include the module in the probe to take the private inner poll address.
sed 's|^//!|//|' src/node115-base/src/scheduled.rs > "$out/scheduled.rs"
rustc +1.95.0 --crate-name sched --edition=2024 -C opt-level=3 -C overflow-checks=yes \
    -C relocation-model=pie -C codegen-units=8 -C lto=thin -C llvm-args=-import-instr-limit=0 \
    -C save-temps --out-dir "$out" --remap-path-prefix "$out=timer" \
    -L "dependency=$d" -L "dependency=$t" \
    --extern "tokio=$(echo "$t"/libtokio-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$out/driver.rs"
