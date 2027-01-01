#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
template=research/work-items/RE-002-node115-alloc-ring-row-units/probe.rs
source=src/node115-base/src/l1_map.rs
root=$1

probe() {
    out="$root/$mode/$1"
    mkdir -p "$out"
    sed "s@L1_MAP@$PWD/$source@;s@= KEY;@= $2;@;s@= VAL;@= $3;@" "$template" >"$out/p.rs"
    if [ "$2" = String ]; then
        sed -i '/b(other_tree as/d' "$out/p.rs"
    fi
    flags=()
    if [ "$1" = 236c270 ]; then flags+=(-Cllvm-args=-inline-threshold=225); fi
    taskset -c 0-4 rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes \
        -Awarnings -Csymbol-mangling-version=v0 -Clto=thin --crate-name=p --emit=obj \
        --target=x86_64-unknown-linux-gnu -Ccodegen-units=3 "${flags[@]}" --out-dir "$out" "$out/p.rs"
}

for mode in a b; do
    probe 234e000 String '((L1Map<u64,u64>,L1Map<u64,u64>),u64)'
    probe 2353f10 '()' '([u64;6], L1Map<u64, [u64; 11]>,L1Map<u64,[u64;11]>)'
    probe 2359970 String 'O<9>'
    probe 236c270 u64 '(O<4>,O<26>)'
    probe 23718d0 '[u64;4]' 'O<9>'
    probe 23762f0 '()' 'O<26>'
    probe 237cd20 '()' 'O<21>'
done
mode=control
probe 2353f10 '[u64;6]' '(L1Map<u64, [u64; 11]>, L1Map<u64, [u64; 11]>)'
