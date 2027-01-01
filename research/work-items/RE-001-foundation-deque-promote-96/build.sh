#!/bin/bash
set -euo pipefail
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
packet=$(cd "$(dirname "$0")" && pwd)
base="$packet/../../../src/node115-base/src/l1_map.rs"
out=${1:?pass an empty build directory}
mkdir -p "$out"
out=$(cd "$out" && pwd)
for pass in a b; do
    for variant in collect slice vector control shifted_collect shifted_slice shifted_vector; do
        d="$out/$pass/$variant"
        mkdir -p "$d"
        cp "$packet"/{consumers,jem}.rs "$d/"
        cp "$base" "$d/l1_map.rs"
        (
            cd "$d"
            units=3
            level=225
            case "${variant#shifted_}" in
                collect) flags=(--crate-type=cdylib) ;;
                control) flags=(--crate-type=cdylib --cfg control) ;;
                slice) flags=(--cfg walk); units=4 ;;
                vector) flags=(--cfg walk); units=4; level=300 ;;
            esac
            if [[ $variant == shifted_* ]]; then flags+=(--cfg shifted); fi
            rustc +1.95.0 --edition=2024 --crate-name=tree -Copt-level=3 -Coverflow-checks=yes \
                -Ccodegen-units="$units" -Clinker=true -Csave-temps -Csymbol-mangling-version=v0 \
                --emit=obj -Clto=thin -Cllvm-args=-inline-threshold="$level" "${flags[@]}" consumers.rs
        )
    done
done
(
    cd "$out/a/collect"
    rustc +1.95.0 --edition=2024 --crate-name=tree --test -Coverflow-checks=yes -Copt-level=3 \
        consumers.rs -o "$out/semantics"
    "$out/semantics" --test-threads=1 'tests::transfer_'
)
