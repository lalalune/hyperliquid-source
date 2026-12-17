#!/bin/bash
set -eu
p=$(dirname "$0")
out=$1
mkdir -p "$out"
export CARGO_TARGET_DIR="$out/target"
cargo +1.95.0 build --offline --locked --release -j2 --manifest-path src/node115-base/Cargo.toml
d=$CARGO_TARGET_DIR/release
opts=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pic -Ccodegen-units=1 -Clto=off)
rustc +1.95.0 "${opts[@]}" --crate-type=rlib --out-dir "$out" "$p/provider.rs"
rustc +1.95.0 "${opts[@]}" --crate-type=bin --emit=obj --extern node115_base="$d/libnode115_base.rlib" \
    --extern provider="$out/libprovider.rlib" -Ldependency="$d/deps" -o "$out/lazy.o" "$p/roots.rs"
