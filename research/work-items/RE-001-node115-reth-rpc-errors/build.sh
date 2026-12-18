#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
out=$1
cargo +1.95.0 build --locked --offline -j4 --release \
  --manifest-path "$p/../RE-001-node115-secp-global-contexts/Cargo.toml" \
  --target-dir "$out/allocator" -p tikv-jemallocator
cargo +1.95.0 build --locked --offline -j4 --release \
  --manifest-path "$p/../RE-001-node115-revert-decode/Cargo.toml" \
  --target-dir "$out/primitive" -p alloy-primitives -p const-hex
d=$out/allocator/release/deps
b=$out/primitive/release/deps
mkdir -p "$out/obj"
RAYON_NUM_THREADS=4 rustc +1.95.0 -O -Coverflow-checks=yes --edition=2021 \
  -Ccodegen-units=4 -Cllvm-args=-inline-cold-callsite-threshold=55 \
  -Clto=thin -Csave-temps -Clinker=true --out-dir "$out/obj" \
  -L "dependency=$d" -L "dependency=$b" \
  --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" \
  --extern "bytes=$(echo "$b"/libbytes-*.rlib)" "$p/refine.rs"
