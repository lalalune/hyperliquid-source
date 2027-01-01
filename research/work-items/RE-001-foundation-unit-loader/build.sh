#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
p=$(dirname "$0")
items=research/work-items
for mode in a b empty high; do
    out=$1/$mode
    mkdir -p "$out/base/src/l1_map"
    cp "$items/RE-001-foundation-entry-2dba5e0/allocator.rs" "$out/"
    cp "$items/RE-001-node115-foundation-l1map-insert-calls/src/l1_map/"{entry,mod}.rs "$out/base/src/l1_map/"
    (cd "$out" && python3 -) < "$items/RE-001-foundation-insert-2dc2a60/borrow.py"
    cp "$p/main.rs" "$out/"
    limit=100; opts=()
    case $mode in empty) opts=(--cfg empty) ;; high) limit=120 ;; esac
    (cd "$out" && taskset -c 0-4 rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu \
        -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=2 -Csymbol-mangling-version=v0 \
        -Clto=thin -Clinker=true -Cllvm-args=-import-instr-limit="$limit" \
        --emit=obj --crate-name=probe "${opts[@]}" main.rs)
done
