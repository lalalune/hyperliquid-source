#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
for mode in a b control; do
    out="$1/$mode"
    mkdir -p "$out"
    key='()'
    val='O<22>'
    if [[ $mode == control ]]; then
        key=u64
        val='O<21>'
    fi
    sed "s@L1_MAP@$PWD/src/node115-base/src/l1_map.rs@;s@= KEY;@= $key;@;s@= VAL;@= $val;@" \
        research/work-items/RE-002-node115-alloc-ring-row-units/probe.rs >"$out/p.rs"
    taskset -c 0-4 rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes \
        -Awarnings -Csymbol-mangling-version=v0 -Clto=thin --crate-name=p --emit=obj \
        --remap-path-prefix="$PWD"=. --target=x86_64-unknown-linux-gnu -Ccodegen-units=3 --out-dir "$out" "$out/p.rs"
done
