#!/bin/bash
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
items=$(dirname "$packet")
votes=$items/RE-001-node115-alt-vote-ordering
out=$(realpath -m "${1:?use a new directory under work/}")
mkdir "$out"
flags=(+1.95.0 --edition=2024 --target=x86_64-unknown-linux-gnu -Copt-level=3
       -Coverflow-checks=yes -Csymbol-mangling-version=v0)
for mode in first second control; do
    mkdir "$out/$mode"
    cp "$packet/main.rs" "$votes/src/action.rs" "$items/RE-001-node115-alt-vote-maps/src/l1_map.rs" \
       "$items/RE-001-foundation-entry-2dba5e0/allocator.rs" "$out/$mode/"
    rustc "${flags[@]}" --crate-type=rlib --out-dir "$out/$mode" --crate-name=base_types "$votes/base-types/src/lib.rs"
    opts=()
    if [[ $mode == control ]]; then opts=(--cfg control); fi
    (cd "$out/$mode" && rustc "${flags[@]}" -Ccodegen-units=3 -Clto=thin -Clinker=true \
        -Cllvm-args=-import-instr-limit=100 --emit=obj --crate-name=probe "${opts[@]}" \
        --extern base_types=libbase_types.rlib main.rs)
done
