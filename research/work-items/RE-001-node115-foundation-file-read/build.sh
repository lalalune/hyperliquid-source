#!/usr/bin/env bash
set -eu
out=$1; deps=$2
mkdir -p "$out"
rustc +1.95.0 --crate-name driver --edition=2024 -C opt-level=3 -C codegen-units=1 -C overflow-checks=yes -C save-temps -C relocation-model=pie \
    --out-dir "$out" -L "dependency=$deps" --extern "anyhow=$(echo "$deps"/libanyhow-*.rlib)" --extern "integrated=$(echo "$deps"/libnode115_base-*.rlib)" -C lto=thin \
    --extern "tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib)" "$(dirname "$0")/main.rs"
