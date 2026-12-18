#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
map=src/node115-base/src/l1_map.rs
echo "078e5d6b1a638c2642d48f4c360d5cdb114a634bb6e99f8783a0caa649743fdf  $map" | sha256sum -c -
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
    rustc +1.95.0 "${args[@]}" --test -o "$d/tests"
    "$d/tests" --test-threads=1
done
python3 -B "$p/compare.py" "$@"
