#!/usr/bin/env bash
set -eu
m=research/work-items/RE-002-i3929-h2-tracing-log-census/harness/Cargo.toml
out=$1
cargo +1.95.0 rustc --locked --offline --release -j2 --manifest-path "$m" \
    --target-dir "$out" -p tikv-jemallocator --lib -- -Cembed-bitcode=yes
d="$out/release/deps"
libs=("$d"/libtikv_jemallocator-*.rlib)
test "${#libs[@]}" = 1
for mode in single paired drivers; do
    mkdir -p "$out/$mode"
    rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Clto=thin -Csave-temps \
        -Cllvm-args=-import-instr-limit=150 -L dependency="$d" \
        --extern tikv_jemallocator="${libs[0]}" "$(dirname "$0")/margin.rs" --cfg "$mode" -o "$out/$mode/init"
done
