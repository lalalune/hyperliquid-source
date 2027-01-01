#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
p=$(dirname "$0")
for mode in a b order partition; do
    out="$1/$mode"
    mkdir -p "$out"
    cp "$p/p.rs" research/work-items/RE-001-foundation-map-promotion/jem.rs "$out/"
    units=3
    layout=list_first
    if [[ $mode == order ]]; then layout=tree_first; fi
    if [[ $mode == partition ]]; then units=4; fi
    taskset -c 0-4 rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes \
        -Csymbol-mangling-version=v0 -Clto=thin --emit=obj -Ccodegen-units="$units" \
        --cfg "$layout" --out-dir "$out" "$out/p.rs"
done
