#!/usr/bin/env bash
set -euo pipefail
export RAYON_NUM_THREADS=3
out=$1
wave=research/work-items/RE-002-node115-thinlto-wave3-census/w3_revm41
mkdir -p "$out/obj"
cargo +1.95.0 build --release --offline --locked -j3 --manifest-path "$wave/Cargo.toml" \
    --target-dir "$out" -p revm-context-interface
d="$out/release/deps"
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Csave-temps -Clinker=true \
    -Clto=thin -Ccodegen-units=8 -L "dependency=$d" --out-dir "$out/obj" \
    --extern "revm_context_interface=$(echo "$d"/librevm_context_interface-*.rlib)" "$(dirname "$0")/price.rs"
