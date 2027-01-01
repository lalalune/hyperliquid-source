#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
p=$(dirname "$0")
shared=research/work-items/RE-001-foundation-unwind-pair
args=(taskset -c 0-4 rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0)
for mode in a b control peer; do
    out="$1/$mode"
    mkdir -p "$out"
    cp "$shared"/{share,rows,app,jem}.rs "$p/types.rs" "$out/"
    units=4
    if [[ $mode == peer ]]; then cp "$p/peer.rs" "$out/types.rs"; fi
    if [[ $mode == control ]]; then units=5; fi
    (cd "$out"
     "${args[@]}" -Cembed-bitcode=yes --crate-type=rlib share.rs -o libshare.rlib
     "${args[@]}" --extern share=libshare.rlib --crate-name=p --crate-type=cdylib \
         -Clto=thin -Clinker=true -Csave-temps -Ccodegen-units="$units" \
         --cfg roots -Cllvm-args=-inline-threshold=225 app.rs)
done
