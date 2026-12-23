#!/bin/bash
set -eu
p=$(dirname "$0")
harness=research/work-items/RE-006-node115-orderbook-twap-writers/harness
cargo +1.95.0 build --manifest-path "$harness/Cargo.toml" --target-dir "$1" --release --locked --offline -j2
d=$1/release/deps
args=()
for lib in chrono serde rmp rmp_serde tikv_jemallocator; do
    files=("$d"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
out=$1/dated-pair
mkdir -p "$out"
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=4 -Cllvm-args=-import-instr-limit=100 \
    -Cllvm-args=-threads=2 --emit=obj -Clto=thin -Clinker=true --out-dir "$out" -L "dependency=$d" "${args[@]}" --crate-name pair "$p/pair.rs"
