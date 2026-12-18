#!/bin/bash
set -eu
p=$(dirname "$0")
out=$1
base=research/work-items/RE-001-node115-reth-genesis-drop
cargo +1.95.0 build --manifest-path "$base/Cargo.toml" --target-dir "$out" --release --locked --offline -j2 --config 'profile.release.lto="thin"'
d=$out/release/deps
rustc +1.95.0 --edition=2021 --crate-name once_cell --crate-type rlib -O --cfg 'feature="std"' --cfg 'feature="alloc"' --cfg 'feature="race"' --out-dir "$out" src/node115-db/vendor/once_cell-1.21.4/src/lib.rs
rustc +1.95.0 --edition=2021 --crate-type rlib -O -Coverflow-checks=yes -Ccodegen-units=16 --out-dir "$out" -L "dependency=$d" --extern once_cell="$out/libonce_cell.rlib" --extern bytes="$(echo "$d"/libbytes-*.rlib)" "$p/seal.rs"
rustc +1.95.0 -O -Coverflow-checks=yes --edition=2021 -Clto=thin -Csave-temps -Ccodegen-units=16 --out-dir "$out" -L "dependency=$d" --extern tikv_jemallocator="$(echo "$d"/libtikv_jemallocator-*.rlib)" "$p/dup.rs"
