#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
packet=$(dirname "$0")
items=research/work-items
votes=$items/RE-001-node115-alt-vote-ordering
flags=(+1.95.0 --edition=2024 --target=x86_64-unknown-linux-gnu -Copt-level=3
       -Coverflow-checks=yes -Csymbol-mangling-version=v0)
for mode in a b high single; do
    out=$1/$mode
    mkdir -p "$out"
    cp "$packet/main.rs" "$votes/src/action.rs" "$items/RE-001-node115-alt-vote-maps/src/l1_map.rs" \
       "$items/RE-001-foundation-entry-2dba5e0/allocator.rs" "$out/"
    rustc "${flags[@]}" --crate-type=rlib --out-dir "$out" --crate-name=base_types "$votes/base-types/src/lib.rs"
    limit=100
    opts=(--cfg split)
    case $mode in high) limit=120 ;; single) opts=() ;; esac
    (cd "$out" && taskset -c 0-3 rustc "${flags[@]}" -Ccodegen-units=2 -Clto=thin -Clinker=true \
        -Cllvm-args=-import-instr-limit="$limit" --emit=obj --crate-name=probe "${opts[@]}" \
        --extern base_types=libbase_types.rlib main.rs)
done
