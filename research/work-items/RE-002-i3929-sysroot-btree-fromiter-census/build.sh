#!/bin/sh
# Deterministic offline rustc 1.95.0 ThinLTO build: zero external crates.
# jem_abi.rs reproduces the tikv-jemallocator 0.6.0 GlobalAlloc lowering (_rjem_je_* calls);
# it is the only file using `unsafe` (GlobalAlloc requires it). bt_big.rs and main.rs forbid unsafe code.
# Usage: build.sh <out-root>
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:?usage: build.sh <out-root>}
DIR="$OUT/bt_big"
rm -rf "$DIR"
mkdir -p "$DIR"
FLAGS="-C opt-level=3 -C overflow-checks=yes --target x86_64-unknown-linux-gnu --edition=2021"
rustc +1.95.0 $FLAGS --crate-type=rlib --crate-name=jem_abi -C embed-bitcode=yes -C codegen-units=16 \
    -o "$DIR/libjem_abi.rlib" "$HERE/harness/jem_abi.rs"
rustc +1.95.0 $FLAGS --crate-type=rlib --crate-name=hl_sysroot_b2_lib -C embed-bitcode=yes -C codegen-units=16 \
    -o "$DIR/libhl_sysroot_b2_lib.rlib" "$HERE/harness/bt_big.rs"
rustc +1.95.0 $FLAGS --crate-type=bin --crate-name=hl_sysroot_b2_bin -C lto=thin -C save-temps -C codegen-units=16 \
    --extern "jem_abi=$DIR/libjem_abi.rlib" --extern "hl_sysroot_b2_lib=$DIR/libhl_sysroot_b2_lib.rlib" \
    -o "$DIR/hl_sysroot_b2_bin" "$HERE/harness/main.rs"
