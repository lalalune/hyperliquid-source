#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
map=src/node115-base/src/l1_map.rs
echo "92e1b4a9fc789ac6f75a1f50d034b079959c85fdbf2395e54ac895dcf24ac1e2  $map" | sha256sum -c -
for i in a b;do
    d=work/debit-$i
    dep=work/ob-deps-$i/release/deps
    mkdir -p "$d"
    cp "$p"/{track,split,fixtures}.rs "$d/"
    sed 's/    pub fn entry(/    #[inline(always)]\n    pub fn entry(/' "$map" >"$d/map.rs"
    alloc=("$dep"/libtikv_jemallocator-*.rlib)
    test "${#alloc[@]}" = 1
    args=(--edition=2024 -O -Coverflow-checks=yes "$d/track.rs")
    rustc +1.95.0 "${args[@]}" --crate-type=lib --emit=obj --out-dir "$d" \
        -Ccodegen-units=16 -Ldependency="$dep" --extern tikv_jemallocator="${alloc[0]}"
    # The debit body comes from a second object without local ThinLTO.
    mkdir -p "$d/debit"
    rustc +1.95.0 "${args[@]}" --crate-type=lib --emit=obj --out-dir "$d/debit" \
        -Ccodegen-units=16 -Clto=off -Ldependency="$dep" --extern tikv_jemallocator="${alloc[0]}"
    rustc +1.95.0 "${args[@]}" --test -o "$d/tests"
    "$d/tests" --test-threads=1
done
python3 -B "$p/compare.py" "$@"
