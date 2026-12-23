#!/bin/bash
set -eu
p=$(dirname "$0")
d=$1
deps=$d/release/deps
m=research/work-items/RE-002-i3929-chrono-delayedformat-census/harness/Cargo.toml
CARGO_TARGET_DIR="$PWD/$d" RUSTFLAGS="-C save-temps" cargo +1.95.0 build -p chrono -p tikv-jemallocator --release -j3 --offline --locked --manifest-path "$m"
common=(+1.95.0 --edition=2024 -O -Ccodegen-units=16 -Csave-temps -Clto=thin -Coverflow-checks=yes)
rustc "${common[@]}" "$p/channel.rs" -o "$d/channel"
rustc "${common[@]}" --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) --extern chrono=$(echo "$deps"/libchrono-*.rlib) -Ldependency="$deps" "$p/time.rs" -o "$d/time"
deps=$2/release/deps
rustc "${common[@]}" -Cllvm-args=-inline-threshold=50 --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) --extern tokio=$(echo "$deps"/libtokio-*.rlib) -Ldependency="$deps" "$p/socket.rs" -o "$d/socket"
rustc "${common[@]}" "$p/path.rs" -o "$d/path"
