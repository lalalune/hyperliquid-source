#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
out=$1
CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build --release --locked --offline -j4 \
    --manifest-path "$p/../RE-001-node115-reth-genesis-drop/Cargo.toml" \
    --target-dir "$out/alloc" -p tikv-jemallocator
cargo +1.95.0 build --release --locked --offline -j4 \
    --manifest-path "$p/../RE-002-i11389-revm-lazy-opcodes/harness/Cargo.toml" \
    --target-dir "$out/revm" -p revm-context-interface
d=$out/alloc/release/deps
r=$out/revm/release/deps
mkdir -p "$out/obj"
RAYON_NUM_THREADS=4 rustc +1.95.0 -O -Coverflow-checks=yes --edition=2021 \
    -Ccodegen-units=4 -Clto=thin -Csave-temps -Clinker=true --out-dir "$out/obj" \
    -L "dependency=$d" -L "dependency=$r" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" \
    --extern "revm_context_interface=$(echo "$r"/librevm_context_interface-*.rlib)" \
    "$p/convert.rs"
