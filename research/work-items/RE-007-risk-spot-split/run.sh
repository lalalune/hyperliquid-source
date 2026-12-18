#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
for i in a b;do
    d=work/refresh-$i
    dep=work/ob-deps-$i/release/deps
    mkdir -p "$d"
    alloc=("$dep"/libtikv_jemallocator-*.rlib)
    test "${#alloc[@]}" = 1
    args=(--edition=2024 -O -Coverflow-checks=yes "$p/split.rs")
    rustc +1.95.0 "${args[@]}" -Clto=thin -Ccodegen-units=2 -Csave-temps \
        -Ldependency="$dep" --extern tikv_jemallocator="${alloc[0]}" --out-dir "$d"
    rustc +1.95.0 "${args[@]}" --test -o "$d/tests"
    "$d/tests" --test-threads=1
done
python3 -B "$p/compare.py" "$@"
