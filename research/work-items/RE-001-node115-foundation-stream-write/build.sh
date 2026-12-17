#!/usr/bin/env bash
set -eu
out=$1
d=$2
here=$(dirname "$0")
mkdir -p "$out"
flags=(--edition=2024 -C opt-level=3 -C overflow-checks=yes -C codegen-units=1
       --out-dir "$out" -L "dependency=$d" --extern "chrono=$(echo "$d"/libchrono-*.rlib)")
rustc +1.95.0 --crate-name support --crate-type rlib "${flags[@]}" -A dead_code \
    -C embed-bitcode=yes "$here/support.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C save-temps -C lto=thin \
    --extern "support=$out/libsupport.rlib" --extern "anyhow=$(echo "$d"/libanyhow-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$here/main.rs"
