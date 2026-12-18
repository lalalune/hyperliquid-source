#!/usr/bin/env bash
set -eu
out=$1
here=$(dirname "$0")
orig=research/work-items/RE-001-i3912-outcome-deploy-clone/probe
deps=$out/cache/release/deps
RUSTFLAGS=-Csave-temps cargo +1.95.0 build -j 3 --quiet --offline --release --locked --lib \
    --manifest-path "$orig/Cargo.toml" --target-dir "$out/cache"
dir=$out/meta
mkdir -p "$dir"
rustc +1.95.0 --edition=2024 --crate-name trial -Copt-level=3 -Coverflow-checks=yes \
    -Ccodegen-units=6 -Clto=thin -Csave-temps -Ldependency="$deps" \
    --extern tikv_jemallocator="$(echo "$deps"/libtikv_jemallocator-*.rlib)" \
    --out-dir "$dir" "$here/perp.rs"
