#!/usr/bin/env bash
set -eu
out=$1
d=$2
packet=$(dirname "$0")
mkdir -p "$out"
flags=(--edition=2021 -Copt-level=3 -Ccodegen-units=16 -Coverflow-checks=yes
       -Adead_code --out-dir "$out" -L "dependency=$d" --extern "anyhow=$(echo "$d"/libanyhow-*.rlib)")
rustc +1.95.0 --crate-name node115_base --crate-type rlib "${flags[@]}" -Cembed-bitcode=yes \
    --extern "chrono=$(echo "$d"/libchrono-*.rlib)" "${packet%-*}/base.rs"
flags+=(-L "dependency=$out" --extern "node115_base=$out/libnode115_base.rlib")
rustc +1.95.0 --crate-name bound --crate-type rlib "${flags[@]}" -Cembed-bitcode=yes "$packet/bound.rs"
flags+=(--extern "bound=$out/libbound.rlib")
rustc +1.95.0 --crate-name backend --crate-type rlib "${flags[@]}" -Cembed-bitcode=yes "$packet/backend.rs"
rustc +1.95.0 --crate-name driver --crate-type bin "${flags[@]}" -Clto=thin -Csave-temps \
    --extern "backend=$out/libbackend.rlib" -L "dependency=$d" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$packet/driver.rs"
