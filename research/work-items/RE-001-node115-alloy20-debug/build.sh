#!/bin/bash
set -eu
p=$(dirname "$0")
m=research/work-items/RE-001-node115-b256-display/Cargo.toml
mkdir -p "$1"
out=$(realpath "$1")
CARGO_TARGET_DIR="$out" RUSTFLAGS="-Cembed-bitcode=yes" cargo +1.95.0 build \
    --manifest-path "$m" --locked --offline --release -j4 -p alloy-primitives
deps="$out/release/deps"
libs=("$deps"/liballoy_primitives-*.rlib)
test "${#libs[@]}" = 1
rustc +1.95.0 --edition=2024 -Copt-level=3 -Clto=thin -Csave-temps -Ccodegen-units=4 \
    -Coverflow-checks=yes --extern alloy_primitives="${libs[0]}" -Ldependency="$deps" \
    "$p/addr.rs" -o "$out/addr"
