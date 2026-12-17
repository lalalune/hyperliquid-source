#!/usr/bin/env bash
set -eu
out=$1
d=$2
h=$3
packet=$(dirname "$0")
mkdir -p "$out"
flags=(--edition=2024 -Copt-level=3 -Ccodegen-units=16 -Clto=thin -Coverflow-checks=yes
       -Adead_code --out-dir "$out" -L "dependency=$h" --extern "anyhow=$(echo "$h"/libanyhow-*.rlib)")
rustc +1.95.0 --crate-name backend --crate-type rlib "${flags[@]}" "$packet/backend.rs"
rustc +1.95.0 --crate-name driver --crate-type bin "${flags[@]}" -Csave-temps \
    --extern "backend=$out/libbackend.rlib" -L "dependency=$d" \
    --extern "node115_base=$(echo "$h"/libnode115_base-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$packet/driver.rs"
