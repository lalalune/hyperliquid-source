#!/bin/bash
set -eu
p=$(dirname "$0")
src=research/work-items/RE-009-node115-abci-rmp-u64-serialize-field/probe
dest=$1
cargo +1.95.0 build --release --offline --locked -j2 --manifest-path "$src/Cargo.toml" --target-dir "$dest/libs"
deps="$dest/libs/release/deps"
args=()
for n in anyhow tikv_jemallocator; do
    lib=("$deps"/lib"$n"-*.rlib)
    test "${#lib[@]}" = 1
    args+=(--extern "$n=${lib[0]}")
done
for cfg in normal wrong; do
    mkdir -p "$dest/$cfg"
    rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps -Ccodegen-units=4 --cfg "$cfg" -L "dependency=$deps" "${args[@]}" "$p/unwind.rs" --out-dir "$dest/$cfg"
done
