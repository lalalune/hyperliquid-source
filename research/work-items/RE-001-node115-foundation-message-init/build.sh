#!/usr/bin/env bash
set -eu
out=$1
d=$2
h=$3
mkdir -p "$out"
flags=(--edition=2024 -C opt-level=3 -C overflow-checks=yes -C codegen-units=16
       -L "dependency=$d" -L "dependency=$h"
       --extern "rustc_hash=$(echo "$d"/librustc_hash-*.rlib)"
       --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)"
       --extern "anyhow=$(echo "$h"/libanyhow-*.rlib)"
       --extern "node115_base=$(echo "$h"/libnode115_base-*.rlib)")
rustc +1.95.0 --crate-name driver "${flags[@]}" --out-dir "$out" -C lto=thin \
    -C save-temps "$(dirname "$0")/driver.rs"
rustc +1.95.0 --crate-name checks "${flags[@]}" --test "$(dirname "$0")/driver.rs" -o "$out/checks"
LINER_FLUSH_PERIOD=5 "$out/checks" --test-threads=1
