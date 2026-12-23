#!/bin/bash
# Run build.sh first for the locked Alloy and jemalloc dependencies.
set -eu
p=$(dirname "$0")
lib=$1/release
mkdir -p "$2/outlined" "$2/inline"
rust=(rustc +1.95.0 --edition=2024 -O --crate-name owned --crate-type=cdylib -Csave-temps -Clto=thin
    -Coverflow-checks=yes -L "dependency=$lib/deps" --extern alloy_consensus="$lib/liballoy_consensus.rlib"
    --extern once_cell="$lib/libonce_cell.rlib" --extern tikv_jemallocator="$lib/libtikv_jemallocator.rlib"
    "$p/variants.rs")
"${rust[@]}" -Ccodegen-units=3 --cfg outlined --out-dir "$2/outlined"
"${rust[@]}" -Ccodegen-units=1 --out-dir "$2/inline"
mkdir -p "$2/joined"
"${rust[@]}" -Ccodegen-units=3 -Cllvm-args=-inline-threshold=200 --out-dir "$2/joined"
