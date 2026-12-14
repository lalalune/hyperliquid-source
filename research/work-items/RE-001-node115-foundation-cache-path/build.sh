#!/usr/bin/env bash
set -eu
out=$1
deps=$2
mkdir -p "$out"
CARGO_TARGET_DIR="$PWD/$out/globals" CARGO_PROFILE_RELEASE_LTO=thin \
    CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true cargo +1.95.0 build --locked --release --offline \
    --manifest-path src/global-constants/Cargo.toml
globals="$out/globals/release/deps"
rustc +1.95.0 --crate-name driver --edition=2024 -C opt-level=3 -C codegen-units=16 \
    -C overflow-checks=yes -C save-temps --out-dir "$out" -C lto=thin \
    -L "dependency=$deps" -L "dependency=$globals" \
    --extern "anyhow=$(echo "$deps"/libanyhow-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib)" \
    --extern "global_constants=$(echo "$globals"/libglobal_constants-*.rlib)" \
    research/work-items/RE-001-node115-foundation-cache-path/driver.rs
