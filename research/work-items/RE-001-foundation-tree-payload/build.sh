#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
p=$(dirname "$0")
items=research/work-items
args=(taskset -c 0-4 rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 -Adead-code)
for mode in a b control; do
    out="$1/$mode"
    mkdir -p "$out"
    extra=()
    if [[ $mode == control ]]; then extra=(--cfg control); fi
    cp "$p/app.rs" "$out/"
    cp "$items/RE-001-foundation-map-promotion/jem.rs" "$out/"
    "${args[@]}" -Cembed-bitcode=yes --crate-type=rlib "$items/RE-001-foundation-record-drop/share.rs" -o "$out/libshare.rlib"
    "${args[@]}" --extern share="$out/libshare.rlib" --crate-name=p --crate-type=cdylib \
        -Clto=thin -Clinker=true --emit=obj --out-dir "$out" -Ccodegen-units=4 \
        -Cllvm-args=-inline-threshold=270 "${extra[@]}" "$out/app.rs"
done
