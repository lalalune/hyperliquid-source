#!/bin/bash
set -euo pipefail
out=$1
p=research/work-items/RE-011-i3922-simulation-spawn
t=$out/tokio/release/deps
j=$out/alloc/release/deps
for units in 3 8; do
    mkdir -p "$out/range/$units"
    rustc +1.95.0 --edition=2021 --crate-name=probe -O -C overflow-checks=yes \
        -C codegen-units=$units -C symbol-mangling-version=v0 -Clto=thin -Csave-temps \
        -Cllvm-args=-inline-cold-callsite-threshold=45 -L dependency="$t" \
        --extern tokio="$(echo "$t"/libtokio-*.rlib)" -L dependency="$j" \
        --extern tikv_jemallocator="$(echo "$j"/libtikv_jemallocator-*.rlib)" \
        --out-dir "$out/range/$units" "$p/range.rs"
done
