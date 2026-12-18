#!/bin/bash
set -eu
p=$(dirname "$0")
out=$1
base=research/work-items/RE-001-node115-reth-genesis-drop
cargo +1.95.0 build --manifest-path "$base/Cargo.toml" --target-dir "$out" --release --locked --offline -j2 --config 'profile.release.lto="thin"'
d=$out/release/deps
mkdir -p "$out/obj"
rustc +1.95.0 --edition=2024 -O -Coverflow-checks=no -Ccodegen-units=16 \
    -Cllvm-args=-import-instr-limit=65 -Csave-temps -Clto=thin -Clinker=true \
    --out-dir "$out/obj" -L "dependency=$d" \
    --extern tikv_jemallocator="$(echo "$d"/libtikv_jemallocator-*.rlib)" "$p/dropvec.rs"
