#!/usr/bin/env bash
set -eu
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
OUT="$1"
RATE_DEPS="$2"
RAYON_DEPS="$3"

mkdir -p "$OUT"
FLAGS=(
    --edition=2024
    -C opt-level=3
    -C overflow-checks=yes
    -C save-temps
    --out-dir "$OUT"
    -L "dependency=$RATE_DEPS"
    -L "dependency=$RAYON_DEPS"
)

rustc +1.95.0 --crate-name rate --crate-type rlib "${FLAGS[@]}" \
    -C codegen-units=16 -C embed-bitcode=yes -C relocation-model=pic \
    --extern "parking_lot=$(echo "$RATE_DEPS"/libparking_lot-*.rlib)" \
    --extern "rustc_hash=$(echo "$RATE_DEPS"/librustc_hash-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$RATE_DEPS"/libtikv_jemallocator-*.rlib)" \
    "$SCRIPT_DIR/rate_crate/lib.rs"

(
    cd "$SCRIPT_DIR/driver_crate"
    rustc +1.95.0 --crate-name evm_rpc_driver "${FLAGS[@]}" \
        -C codegen-units=2 -C lto=thin \
        --extern "rayon_core=$(echo "$RAYON_DEPS"/librayon_core-*.rlib)" \
        --extern "rate=$OUT/librate.rlib" \
        main.rs
)
