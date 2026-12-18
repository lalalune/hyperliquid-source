#!/bin/bash
set -eu
p=$(dirname "$0")
base=research/work-items/RE-007-node115-dex-registry-identity-batch
cargo +1.95.0 build --manifest-path "$base-4/harness/Cargo.toml" --release --locked --offline -j4 --target-dir "$1"
cargo +1.95.0 build -p indexmap --manifest-path "$base-10/harness/Cargo.toml" --release --locked --offline -j4 --target-dir "$1/dexdeps"
d=$1/release/deps
j=$1/dexdeps/release/deps
args=(-L "dependency=$j" --extern "indexmap=$(echo "$j"/libindexmap-*.rlib)")
for lib in impl_serde serde rmp_serde serde_json tikv_jemallocator; do
    args+=(--extern "$lib=$(echo "$d"/lib$lib-*.rlib)")
done
for limit in 50 100; do
    out=$1/deposits$limit
    mkdir -p "$out"
    rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=16 \
        -Cllvm-args=-import-instr-limit="$limit" -Csave-temps -Clto=thin -Clinker=true \
        --out-dir "$out" -L "dependency=$d" "${args[@]}" "$p/replies.rs"
done
