#!/usr/bin/env bash
set -eu
out=$1
d=$2
p=$(dirname "$0")
mkdir -p "$out"
flags=(--edition=2024 -C opt-level=3 -C overflow-checks=yes -C save-temps --out-dir "$out"
       -L "dependency=$d" --extern "anyhow=$(echo "$d"/libanyhow-*.rlib)")
rustc +1.95.0 --crate-name rate --crate-type rlib "${flags[@]}" -C codegen-units=16 \
    -C embed-bitcode=yes -C relocation-model=pic \
    --extern "chrono=$(echo "$d"/libchrono-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$p/lib.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C codegen-units=2 -C lto=thin \
    --extern "rate=$out/librate.rlib" "$p/driver.rs"
