#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
lib=$1/release
json=("$lib"/deps/libserde_json-*.rlib)
test "${#json[@]}" = 1
for case in vector control; do
    out=$2/$case
    mkdir -p "$out"
    flags=()
    if [[ $case == control ]]; then flags+=(--cfg io); fi
    rustc +1.95.0 -O --edition=2024 --crate-type=cdylib -Clto=thin -Csave-temps \
        -Ccodegen-units=16 -Coverflow-checks=yes -Cllvm-args=-import-instr-limit=45 \
        --extern "tikv_jemallocator=$lib/libtikv_jemallocator.rlib" \
        -L "dependency=$lib/deps" --extern "serde_json=${json[0]}" \
        "${flags[@]}" "$p/parent.rs" --out-dir "$out"
done
