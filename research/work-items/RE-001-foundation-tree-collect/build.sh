#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
p=$(dirname "$0")
for mode in a b control; do
    out="$1/$mode"
    mkdir -p "$out"
    flags=(-Cllvm-args=-tail-dup-placement=false)
    if [ "$mode" = control ]; then flags+=(--cfg control); fi
    taskset -c 0-4 rustc +1.95.0 --edition=2024 --crate-type=cdylib --crate-name=tree \
      -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=16 -Clinker=true \
      -Csave-temps -Csymbol-mangling-version=v0 -Cllvm-args=-inline-threshold=170 \
      "${flags[@]}" --out-dir "$out" "$p/tree.rs"
done
