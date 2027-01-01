#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
items=research/work-items
template=$items/RE-001-foundation-insert-2dc6610/main.rs
for kind in twap tagged; do
    for mode in a b control; do
        out=$1/$kind/$mode
        mkdir -p "$out/base/src/l1_map"
        cp "$items/RE-001-foundation-entry-2dba5e0/allocator.rs" "$out/"
        cp "$items/RE-001-node115-foundation-l1map-insert-calls/src/l1_map/"{entry,mod}.rs "$out/base/src/l1_map/"
        (cd "$out" && python3 -) < "$items/RE-001-foundation-insert-2dc2a60/borrow.py"
        if [[ $kind == twap ]]; then
            cp "$template" "$out/main.rs"
        else
            {
                head -6 "$template"
                cat "$items/RE-001-foundation-tagged-tree/value.rs"
                sed -n '/^fn main/,$p' "$template"
            } > "$out/main.rs"
        fi
        limit=100
        if [[ $mode == control ]]; then limit=10; fi
        (cd "$out" && taskset -c 0-4 rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu \
            -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=256 -Csymbol-mangling-version=v0 \
            -Clto=thin -Clinker=true -Cllvm-args=-import-instr-limit="$limit" \
            --emit=obj --crate-name=probe main.rs)
    done
done
