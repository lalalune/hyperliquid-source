#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
p=$(dirname "$0")
args=(taskset -c 0-4 rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0)
for mode in a b control default; do
    out="$1/$mode"
    mkdir -p "$out"
    extra=(-Cllvm-args=-inline-threshold=355)
    if [[ $mode == default ]]; then extra=(); fi
    cfg=()
    if [[ $mode == control ]]; then cfg=(--cfg control); fi
    "${args[@]}" "${cfg[@]}" -Cembed-bitcode=yes --crate-type=rlib "$p/share.rs" -o "$out/libshare.rlib"
    "${args[@]}" --extern share="$out/libshare.rlib" --crate-name=p --crate-type=cdylib \
        -Clto=thin -Clinker=true --emit=obj --out-dir "$out" -Ccodegen-units=4 \
        --cfg roots "${extra[@]}" "$p/app.rs"
done
