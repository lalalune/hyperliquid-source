#!/usr/bin/env bash
set -eu
p=research/work-items/RE-001-node115-foundation-production
out=$1
d=$2
t=$3
mkdir -p "$out"
# Retain the erased future cleanup within the same module as named.
sed 's|^//!|//|' src/node115-base/src/production.rs > "$out/production.rs"
export PRODUCTION_DIR="$(realpath "$out")"
opts=(--edition=2024 -C opt-level=3 -C overflow-checks=yes -C codegen-units=16
      -C save-temps --out-dir "$out" --remap-path-prefix "$PRODUCTION_DIR=production"
      -L "dependency=$t" --extern "tokio=$(echo "$t"/libtokio-*.rlib)")
rustc +1.95.0 --crate-name sched --crate-type=rlib "${opts[@]}" "$p/driver.rs"
rustc +1.95.0 --crate-name watch "${opts[@]}" -C lto=thin -L "dependency=$d" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" \
    --extern "sched=$out/libsched.rlib" "${p%-production}-supervision/main.rs"
