#!/bin/bash
set -eu
p=$(dirname "$0")
base=research/work-items/RE-004-node115-token-info-writers/harness
harness=research/work-items/RE-006-node115-orderbook-twap-writers/harness
cargo +1.95.0 build --manifest-path "$harness/Cargo.toml" --target-dir "$1" --release --locked --offline -j4
d=$1/release/deps
args=()
for lib in chrono serde_json serde rmp_serde tikv_jemallocator; do
    files=("$d"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
out=$1/tokens
mkdir -p "$out"
rustc +1.95.0 -O --edition=2021 --crate-name hex_text --crate-type=rlib -Coverflow-checks=yes "$base/u/src/lib.rs" --out-dir "$out"
args+=(--extern "hex_text=$out/libhex_text.rlib")
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=16 \
    -Cllvm-args=-threads=3 -Csave-temps -Clto=thin -Clinker=true --out-dir "$out" -L "dependency=$d" "${args[@]}" "$p/replies.rs"
