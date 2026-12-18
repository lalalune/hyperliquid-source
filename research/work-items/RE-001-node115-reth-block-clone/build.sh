#!/bin/bash
set -eu
p=$(dirname "$0")
out=$1
base=research/work-items/RE-001-node115-reth-genesis-drop
cargo +1.95.0 build --manifest-path "$base/Cargo.toml" --target-dir "$out" --release --locked --offline -j2 --config 'profile.release.lto="thin"'
d=$out/release/deps
rustc +1.95.0 --edition=2021 --crate-name once_cell --crate-type rlib -O --cfg 'feature="std"' --cfg 'feature="alloc"' --cfg 'feature="race"' --out-dir "$out" src/node115-db/vendor/once_cell-1.21.4/src/lib.rs
mkdir -p "$out/obj"
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=2 \
    -Cllvm-args=-inline-threshold=100 -Csave-temps -Clto=thin -Clinker=true \
    --out-dir "$out/obj" -L "dependency=$d" --extern once_cell="$out/libonce_cell.rlib" \
    --extern bytes="$(echo "$d"/libbytes-*.rlib)" \
    --extern tikv_jemallocator="$(echo "$d"/libtikv_jemallocator-*.rlib)" "$p/block.rs"
# Same stride and alignment, but no transaction cleanup that can unwind.
mkdir -p "$out/control"
sed 's/pub struct Tx(\[u128; 19\], Bytes);/pub struct Tx([u128; 19], [u8; 32]);/' "$p/block.rs" >"$out/control/block.rs"
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=2 \
    -Cllvm-args=-inline-threshold=100 -Csave-temps -Clto=thin -Clinker=true \
    --out-dir "$out/control" -L "dependency=$d" --extern once_cell="$out/libonce_cell.rlib" \
    --extern bytes="$(echo "$d"/libbytes-*.rlib)" \
    --extern tikv_jemallocator="$(echo "$d"/libtikv_jemallocator-*.rlib)" "$out/control/block.rs"
