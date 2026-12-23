#!/usr/bin/env bash
set -eu
lib=$1/release
p=$(dirname "$0")
mkdir -p "$2"
rustc +1.95.0 -O --edition=2024 --crate-type=cdylib -Clto=thin -Csave-temps \
    -Cllvm-args=-import-instr-limit=45 -Ccodegen-units=16 -Coverflow-checks=yes \
    --extern "tikv_jemallocator=$lib/libtikv_jemallocator.rlib" -L "dependency=$lib/deps" \
    "$p/field.rs" --out-dir "$2"
