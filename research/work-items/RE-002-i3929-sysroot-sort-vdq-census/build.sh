#!/bin/sh
# Deterministic offline rustc 1.95.0 ThinLTO build for the 3 zero-dependency sysroot modules.
# Usage: build.sh <out-root> [module ...]
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:?usage: build.sh <out-root> [module ...]}
shift || true
MODS=${*:-sort_vdq sort_key sort_extra}

for mod in $MODS; do
    DIR="$OUT/$mod"
    rm -rf "$DIR"
    mkdir -p "$DIR"
    rustc +1.95.0 --edition=2021 --crate-type=rlib --crate-name=hl_sysroot_b2_lib \
        -C opt-level=3 -C overflow-checks=yes -C embed-bitcode=yes -C codegen-units=16 \
        --target x86_64-unknown-linux-gnu \
        -o "$DIR/libhl_sysroot_b2_lib.rlib" "$HERE/harness/$mod.rs"
    rustc +1.95.0 --edition=2021 --crate-type=bin --crate-name=hl_sysroot_b2_bin \
        -C opt-level=3 -C overflow-checks=yes -C lto=thin -C save-temps -C codegen-units=16 \
        --target x86_64-unknown-linux-gnu \
        --extern "hl_sysroot_b2_lib=$DIR/libhl_sysroot_b2_lib.rlib" \
        -o "$DIR/hl_sysroot_b2_bin" "$HERE/harness/main.rs"
done
