#!/usr/bin/env bash
# Rebuild draw::random_u32 (node #115 window 0x5a70e20) with rustc 1.95.0.
# Usage: build.sh OUT DEPS [DRAW_CODEGEN_UNITS [DRAW_RELOCATION_MODEL [SOURCE]]]
# DEPS is the release/deps directory of the locked offline cargo build of
# research/work-items/RE-001-node115-foundation-registration-retry/Cargo.toml
# (rand 0.8.5, rand_core 0.6.4, rand_chacha 0.3.1).
set -eu
p=research/work-items/RE-001-node115-thread-rng-draw-u32
out=$1
d=$2
units=${3:-1}
model=${4:-pie}
source=${5:-$p/draw.rs}
mkdir -p "$out"
flags=(--remap-path-prefix "$out=draw" --edition=2021 -C opt-level=3 -C overflow-checks=yes
       -C save-temps --out-dir "$out" -L "dependency=$d" -L "dependency=$out")
rustc +1.95.0 --crate-name draw "${flags[@]}" -C codegen-units="$units" --crate-type rlib \
    -C embed-bitcode=yes -C relocation-model="$model" --extern "rand=$(echo "$d"/librand-*.rlib)" "$source"
rustc +1.95.0 --crate-name park "${flags[@]}" -C codegen-units=16 -C lto=thin -C relocation-model=pie \
    --extern "draw=$out/libdraw.rlib" "$p/main.rs"
