#!/bin/bash
set -eu
d=$(dirname "$0")
target=work/p19/reader/$1
p=research/work-items/RE-009-node115-abci-rmp-u64-serialize-field/probe
cargo +1.95.0 build --release --offline --locked -j3 --manifest-path "$p/Cargo.toml" --target-dir "$target/libs"
deps="$target/libs/release/deps"
args=()
for name in serde fu anyhow tikv_jemallocator; do
    lib=("$deps"/lib"$name"-*.rlib)
    test "${#lib[@]}" = 1
    args+=(--extern "$name=$lib")
done
mkdir -p "$target/write"
rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps -Ccodegen-units=16 -L "dependency=$deps" "${args[@]}" "$d/limits.rs" --out-dir "$target/write"
