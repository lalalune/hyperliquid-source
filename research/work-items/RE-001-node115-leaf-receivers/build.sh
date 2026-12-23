#!/bin/bash
set -eu
p=$(dirname "$0")
m=research/work-items/RE-009-node115-archive-value-ownership
cargo +1.95.0 build -j5 --release --locked --offline --manifest-path "$m/Cargo.toml" \
    -p alloy-consensus -p alloy-primitives -p once_cell -p tikv-jemallocator --target-dir "$1"
lib=$1/release
mkdir -p "$2"
rustc +1.95.0 --edition=2024 -O --crate-type=cdylib -Ccodegen-units=2 -Csave-temps -Clto=thin \
    -Coverflow-checks=yes -L "dependency=$lib/deps" --extern alloy_consensus="$lib/liballoy_consensus.rlib" \
    --extern once_cell="$lib/libonce_cell.rlib" --extern tikv_jemallocator="$lib/libtikv_jemallocator.rlib" \
    --extern alloy_primitives="$lib/liballoy_primitives.rlib" --out-dir "$2" "$p/owned.rs"
