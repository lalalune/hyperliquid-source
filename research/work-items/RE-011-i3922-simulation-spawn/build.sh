#!/bin/bash
# Compile and link the probe to obtain cross-crate ThinLTO objects. Never run it.
set -euo pipefail
out=$1
p=research/work-items/RE-011-i3922-simulation-spawn
tokio=research/work-items/RE-001-node115-foundation-blocking
alloc=research/work-items/RE-011-i3922-permit-wait/harness
export CARGO_BUILD_JOBS=4
cargo +1.95.0 build --manifest-path "$tokio/Cargo.toml" --release --offline --locked --target-dir "$out/tokio"
cargo +1.95.0 build --manifest-path "$alloc/Cargo.toml" --lib --release --offline --locked --target-dir "$out/alloc"
t=$out/tokio/release/deps
j=$out/alloc/release/deps
for units in 3 8; do
    mkdir -p "$out/$units"
    rustc +1.95.0 --edition=2021 --crate-name=probe -O -C overflow-checks=yes \
        -C codegen-units=$units -C symbol-mangling-version=v0 -Clto=thin -Csave-temps \
        -Cllvm-args=-inline-cold-callsite-threshold=45 -L dependency="$t" \
        --extern tokio="$(echo "$t"/libtokio-*.rlib)" -L dependency="$j" \
        --extern tikv_jemallocator="$(echo "$j"/libtikv_jemallocator-*.rlib)" \
        --out-dir "$out/$units" "$p/probe.rs"
done
