#!/usr/bin/env bash
set -eu
out=$1
here=$(dirname "$0")
orig=research/work-items/RE-001-i3912-outcome-deploy-clone/probe
deps=$out/cache/release/deps
RUSTFLAGS=-Csave-temps cargo +1.95.0 build -j 4 --quiet --offline --release --locked --lib \
    --manifest-path "$orig/Cargo.toml" --target-dir "$out/cache"
dir=$out/tracker
mkdir -p "$dir"
rustc +1.95.0 --edition=2024 --crate-name tracker -Copt-level=3 -Coverflow-checks=yes \
    -Ccodegen-units=3 -Clto=thin -Csave-temps -Ldependency="$deps" \
    --extern tikv_jemallocator="$(echo "$deps"/libtikv_jemallocator-*.rlib)" \
    -Clink-arg=-Wl,--unresolved-symbols=ignore-all --out-dir "$dir" "$here/tracker.rs"
