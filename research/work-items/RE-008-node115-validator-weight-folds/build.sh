#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d "$PWD/work/validator-folds.XXXXXXXX")
for pass in first second control; do
    flags=()
    if [[ "$pass" == control ]]; then flags+=(--cfg control); fi
    for units in 2 4; do
        threshold=160
        if [[ "$units" == 4 ]]; then threshold=225; fi
        out=$tmp/$pass/$units
        mkdir -p "$out"
        rustc +1.95.0 --edition=2021 --crate-type=cdylib --crate-name=stake --emit=obj \
            -Copt-level=3 -Crelocation-model=pie -Clto=thin -Ccodegen-units="$units" \
            -Cllvm-args=-inline-threshold="$threshold" -Cllvm-args=-threads=3 \
            -Coverflow-checks=yes "${flags[@]}" --out-dir="$out" "$here/stake.rs"
    done
done
python3 -B "$here/census.py" "$tmp" "$@"
