#!/usr/bin/env bash
set -eu
p=research/work-items/RE-001-node115-foundation-settings
out=$1
d=$2
mkdir -p "$out"
CARGO_TARGET_DIR="$PWD/$out/globals" CARGO_PROFILE_RELEASE_LTO=thin \
    CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true cargo +1.95.0 build -j2 --locked --release --offline \
    --manifest-path src/global-constants/Cargo.toml
CARGO_TARGET_DIR="$PWD/$out/types" cargo +1.95.0 build -j2 --locked --release --offline \
    --manifest-path "$p/Cargo.toml"
g="$out/globals/release/deps"
t="$out/types/release/deps"
flags=(--edition=2024 -C opt-level=3 -C codegen-units=16 -C overflow-checks=yes -C save-temps
       --out-dir "$out" -L "dependency=$t" -L "dependency=$d" -L "dependency=$g")
rustc +1.95.0 --crate-name sched --crate-type rlib "${flags[@]}" \
    --extern "serde_json=$(echo "$t"/libserde_json-*.rlib)" \
    --extern "integrated=$(echo "$d"/libnode115_base-*.rlib)" \
    --extern "global_constants=$(echo "$g"/libglobal_constants-*.rlib)" \
    --extern "anyhow=$(echo "$d"/libanyhow-*.rlib)" "$p/driver.rs"
rustc +1.95.0 --crate-name watch "${flags[@]}" -C lto=thin \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" \
    --extern "sched=$out/libsched.rlib" "${p%-settings}-supervision/main.rs"
