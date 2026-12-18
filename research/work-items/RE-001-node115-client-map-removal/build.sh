#!/bin/bash
set -eu
p=$(dirname "$0")
out=$1
deps=$2
base=$3
lib="$deps/reader/release/deps"
t="$deps/tokio/release/deps"
jem=("$lib"/libtikv_jemallocator-*.rlib)
tokio=("$t"/libtokio-*.rlib)
test "${#jem[@]}" = 1
test "${#tokio[@]}" = 1
args=(+1.95.0 --edition=2024 -O -Coverflow-checks=yes --extern "tokio=${tokio[0]}"
    -L "dependency=$t" --extern "up=$base/libup.rlib" --extern "tikv_jemallocator=${jem[0]}"
    -L "dependency=$lib" --crate-type=cdylib -Clto=thin -Csave-temps)
mkdir -p "$out"/{map,default}
rustc "${args[@]}" -Ccodegen-units=6 -Cllvm-args=-inline-threshold=225 "$p/map.rs" --out-dir "$out/map"
rustc "${args[@]}" -Ccodegen-units=6 "$p/map.rs" --out-dir "$out/default"
