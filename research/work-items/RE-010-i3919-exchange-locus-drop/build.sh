#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
d=$1
deps=$2
mkdir "$d"
rustc +1.95.0 --edition=2021 --crate-type=rlib -Copt-level=3 -Cembed-bitcode=yes \
    -Coverflow-checks=yes "$p/../RE-010-i3919-exchange-house-drop/alloc_glue.rs" --out-dir "$d"
r=$deps/x86_64-unknown-linux-gnu/release/deps
for label in both single; do
    mkdir "$d/$label"
    rustc +1.95.0 --edition=2021 --crate-type=cdylib -Copt-level=3 -Coverflow-checks=yes \
        -Ccodegen-units=16 -Clto=thin -Csave-temps -Clinker=true -Cllvm-args=-threads=2 \
        -Cllvm-args=-inline-threshold=290 -Cllvm-args=-import-instr-limit=52 \
        --extern alloc_glue="$d/liballoc_glue.rlib" -L dependency="$r" -L dependency="$deps/release/deps" \
        --extern fam_a_decode="$(echo "$r"/libfam_a_decode-*.rlib)" --cfg "$label" "$p/probe.rs" -o "$d/$label/lib.so"
done
