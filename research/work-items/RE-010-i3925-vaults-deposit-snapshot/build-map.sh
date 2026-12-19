#!/bin/bash
set -eu
p=$(dirname "$0")
for out in "$@"; do
    deps=$out/release/deps
    flags=(--edition=2024 --crate-name=deposit -Copt-level=3 -Coverflow-checks=yes
           -Ccodegen-units=16 --extern base="$out/libbase.rlib" -L dependency="$deps"
           --extern tikv_jemallocator="$(echo "$deps"/libtikv_jemallocator-*.rlib)")
    rustc +1.95.0 "${flags[@]}" --crate-type=rlib "$p/map.rs" -o "$out/libdeposit.rlib"
    sed 's/std::mem::swap(a, b);/\/\/ keep first/' "$p/map.rs" >"$out/first.rs"
    rustc +1.95.0 "${flags[@]}" --crate-type=rlib "$out/first.rs" -o "$out/libfirst.rlib"
    rustc +1.95.0 "${flags[@]}" --test "$p/map.rs" -o "$out/map-tests"
    "$out/map-tests" --test-threads=1
done
