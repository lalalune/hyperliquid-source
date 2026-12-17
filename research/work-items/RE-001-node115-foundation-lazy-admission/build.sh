#!/usr/bin/env bash
set -eu
p=research/work-items/RE-001-node115-foundation-lock-worker
out=$1
d=$2
r=$3
units=1
mkdir -p "$out"
flags=(--edition=2024 -C opt-level=3 -C overflow-checks=yes -C save-temps --out-dir "$out"
       -L "dependency=$d" -L "dependency=$r")
rustc +1.95.0 --crate-name rate --crate-type rlib "${flags[@]}" -C codegen-units=16 \
    -C embed-bitcode=yes -C relocation-model=pic \
    --extern "parking_lot=$(echo "$d"/libparking_lot-*.rlib)" \
    --extern "rustc_hash=$(echo "$d"/librustc_hash-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$p/lib.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C codegen-units="$units" -C lto=thin \
    --extern "rayon_core=$(echo "$r"/librayon_core-*.rlib)" \
    --extern "rate=$out/librate.rlib" "research/work-items/RE-001-node115-foundation-lazy-admission/driver.rs"
# The cleanup in the called tracking scopes has a separate compilation context.
mkdir -p "$out/cleanup"
rustc +1.95.0 --crate-name driver --edition=2024 -C opt-level=3 -C overflow-checks=yes \
    -C save-temps --out-dir "$out/cleanup" -L "dependency=$d" -L "dependency=$r" \
    -C codegen-units=16 -C lto=thin --extern "rayon_core=$(echo "$r"/librayon_core-*.rlib)" \
    --extern "rate=$out/librate.rlib" "$(dirname "$0")/driver.rs"
