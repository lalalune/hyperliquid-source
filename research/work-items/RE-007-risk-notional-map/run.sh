#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
for i in a b; do
    dep=work/ob-deps-$i/release/deps
    alloc=("$dep"/libtikv_jemallocator-*.rlib)
    test "${#alloc[@]}" = 1
    d=work/notional-map-$i
    mkdir -p "$d"
    args=(--edition=2024 -O -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin
          -Ldependency="$dep" --extern tikv_jemallocator="${alloc[0]}")
    rustc +1.95.0 "${args[@]}" --crate-type=rlib "$p/order.rs" --out-dir "$d"
    rustc +1.95.0 "${args[@]}" "$p/map.rs" --extern order="$d/liborder.rlib" \
        -Csave-temps -Cllvm-args=-threads=3 --out-dir "$d"
    rustc +1.95.0 --edition=2024 -O -Coverflow-checks=yes -Ldependency="$dep" \
        --extern order="$d/liborder.rlib" --test "$p/map.rs" -o "$d/tests"
    "$d/tests" --test-threads=1
done
python3 -B "$p/check_map.py" "$@"
