#!/usr/bin/env bash
set -eu
p=research/work-items/RE-001-node115-foundation-api-url
out=$1
d=$2
mkdir -p "$out"
opts=(--edition=2021 -C opt-level=3 -C overflow-checks=yes -C codegen-units=1
      -C save-temps --out-dir "$out")
rustc +1.95.0 --crate-name config --crate-type=rlib "${opts[@]}" "$p/config.rs"
rustc +1.95.0 --crate-name watch "${opts[@]}" -C lto=thin -L "dependency=$d" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" \
    --extern "config=$out/libconfig.rlib" "$p/driver.rs"
