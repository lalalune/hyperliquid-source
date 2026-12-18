#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-residual-book-return
abi=research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs
for pass in first repeat; do
    d=$1/$pass
    mkdir -p "$d"
    rust=(rustc +1.95.0 --edition=2021 -Adead_code -Copt-level=3 -Coverflow-checks=yes --out-dir "$d")
    "${rust[@]}" --crate-type=rlib "$abi"
    for model in perp spot; do
        "${rust[@]}" --crate-name "$model" --cfg "$model" -Csave-temps -Clto=thin -Cllvm-args=-inline-threshold=160 \
            -Ccodegen-units=16 -Csymbol-mangling-version=v0 --extern jem_abi="$d/libjem_abi.rlib" "$p/book.rs"
    done
done
