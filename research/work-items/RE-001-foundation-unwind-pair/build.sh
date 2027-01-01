#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
p=$(dirname "$0")
args=(taskset -c 0-4 rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0)
for mode in a b control; do
    out="$1/$mode"
    mkdir -p "$out"
    units=5
    if [[ $mode == control ]]; then units=6; fi
    "${args[@]}" -Cembed-bitcode=yes --crate-type=rlib "$p/share.rs" -o "$out/libshare.rlib"
    "${args[@]}" --extern share="$out/libshare.rlib" --crate-name=p --crate-type=cdylib \
        -Clto=thin -Clinker=true -Csave-temps --out-dir "$out" -Ccodegen-units="$units" \
        --cfg roots -Cllvm-args=-inline-threshold=225 "$p/app.rs"
done

for mode in a b control; do
    out="$1/$mode/ring"
    mkdir -p "$out"
    template=research/work-items/RE-002-node115-alloc-ring-row-units/probe.rs
    sed "s@L1_MAP@$PWD/src/node115-base/src/l1_map.rs@;s@= KEY;@= u64;@;s@= VAL;@= Record;@" \
        "$template" >"$out/p.rs"
    cat "$p/types.rs" >>"$out/p.rs"
    units=3
    if [[ $mode == control ]]; then units=5; fi
    "${args[@]}" -Awarnings -Clto=thin --crate-name=p --emit=obj --remap-path-prefix="$PWD"=. --target=x86_64-unknown-linux-gnu \
        -Ccodegen-units="$units" --out-dir "$out" "$out/p.rs"
done
