#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
p=$(dirname "$0")
items=research/work-items
for mode in a b low high row1 row2 str1 str2 wrong; do
    out=$1/$mode
    mkdir -p "$out/base/src/l1_map"
    cp "$items/RE-001-foundation-entry-2dba5e0/allocator.rs" "$out/"
    cp "$items/RE-001-node115-foundation-l1map-insert-calls/src/l1_map/"{entry,mod}.rs "$out/base/src/l1_map/"
    (cd "$out" && python3 -) < "$items/RE-001-foundation-insert-2dc2a60/borrow.py"
    cp "$p/main.rs" "$out/"
    units=4; limit=120; opts=()
    case $mode in low) limit=100 ;; high) limit=145 ;; row*) units=2; opts=(--cfg row) ;; esac
    case $mode in str*|wrong) cp "$p/strings.rs" "$out/main.rs" ;; esac
    if [[ $mode == wrong ]]; then opts=(--cfg wrong); fi
    (cd "$out" && taskset -c 0-4 rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu \
        -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units="$units" -Csymbol-mangling-version=v0 \
        -Clto=thin -Clinker=true -Cllvm-args=-import-instr-limit="$limit" \
        --emit=obj --crate-name=probe "${opts[@]}" main.rs)
done
