#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
p=$(dirname "$0")
args=(taskset -c 0-4 rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0)
for mode in a b; do
    out="$1/$mode"
    mkdir -p "$out"
    "${args[@]}" -Cembed-bitcode=yes --crate-type=rlib "$p/share.rs" -o "$out/libshare.rlib"
    "${args[@]}" --extern share="$out/libshare.rlib" --crate-name=p --crate-type=cdylib \
       -Clto=thin -Clinker=true -Csave-temps --out-dir "$out" -Ccodegen-units=16 "$p/app.rs"
done
