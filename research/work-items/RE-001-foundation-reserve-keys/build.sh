#!/bin/bash
set -euo pipefail
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
packet=$(cd "$(dirname "$0")" && pwd)
src="$packet/../../../src"
out=${1:?pass an empty build directory}
mkdir -p "$out"
out=$(cd "$out" && pwd)
for pass in a b; do
    for profile in collector default wrong_offset skip_class; do
        dir="$out/$pass/$profile"
        mkdir -p "$dir"
        cp "$packet"/{probe,jem}.rs "$dir/"
        cp "$src/node115-base/src/l1_map.rs" "$dir/"
        (
            cd "$dir"
            extra=()
            if [[ $profile != default ]]; then
                extra+=(-Cllvm-args=-disable-postra-machine-sink=true)
            fi
            case $profile in wrong_offset|skip_class) extra+=(--cfg "$profile") ;; esac
            rustc +1.95.0 --edition=2024 --crate-name=tree -Copt-level=3 -Coverflow-checks=yes \
                -Ccodegen-units=4 -Clinker=true -Csave-temps -Csymbol-mangling-version=v0 \
                --emit=obj -Clto=thin -Cllvm-args=-inline-threshold=180 "${extra[@]}" probe.rs
        )
    done
done
(
    cd "$out/a/collector"
    rustc +1.95.0 --edition=2024 --crate-name=tree --test -Coverflow-checks=yes \
        -Copt-level=3 probe.rs -o "$out/semantics"
    "$out/semantics" --test-threads=1 'tests::projection_'
)
