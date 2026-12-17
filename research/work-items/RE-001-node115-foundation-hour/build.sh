#!/usr/bin/env bash
set -eu
out=$1
d=$2
mkdir -p "$out"
rustc +1.95.0 "$(dirname "$0")/main.rs" --crate-name driver --edition=2024 \
    -C codegen-units=1 -C opt-level=3 -C overflow-checks=yes -C lto=thin \
    -C passes=sink -C save-temps -L "dependency=$d" \
    --extern "node115_daycount_date=$(echo "$d"/libnode115_daycount_date-*.rlib)" \
    --extern "chrono=$(echo "$d"/libchrono-*.rlib)" \
    --extern "anyhow=$(echo "$d"/libanyhow-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" \
    --out-dir "$out"
