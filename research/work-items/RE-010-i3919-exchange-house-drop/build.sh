#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
out=$1
mkdir "$out"
rustc +1.95.0 --edition=2021 --crate-type=rlib -Copt-level=3 -Cembed-bitcode=yes \
    -Coverflow-checks=yes "$p/alloc_glue.rs" --out-dir "$out"
for label in 65 100 25 alternative; do
    limit=$label
    flags=()
    if [[ "$label" == alternative ]]; then
        limit=65
        flags=(--cfg alternative)
    fi
    mkdir "$out/$label"
    rustc +1.95.0 --edition=2021 -Cllvm-args=-threads=2 --crate-type=cdylib \
        -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=5 -Clto=thin -Csave-temps \
        -Cllvm-args=-import-instr-limit="$limit" -Clinker=true -Cllvm-args=-inline-threshold=225 \
        --extern alloc_glue="$out/liballoc_glue.rlib" "${flags[@]}" "$p/probe.rs" -o "$out/$label/lib.so"
done
