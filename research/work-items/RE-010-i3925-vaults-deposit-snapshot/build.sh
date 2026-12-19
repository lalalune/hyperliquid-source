#!/bin/bash
set -eu
p=$(dirname "$0")
m=research/work-items/RE-001-i3925-vaults-deposit-shares-narrow/harness/Cargo.toml
for out in "$@"; do
    cargo +1.95.0 build -p tikv-jemallocator --manifest-path "$m" --target-dir "$out" \
        --locked --offline --release -j4
    deps="$out/release/deps"
    flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes)
    rustc +1.95.0 "${flags[@]}" -Cembed-bitcode=yes --crate-name=base --crate-type=rlib \
        "$p/base.rs" -o "$out/libbase.rlib"
    rustc +1.95.0 "${flags[@]}" -Clto=thin -Ccodegen-units=4 -Clink-arg=-Wl,--emit-relocs \
        "$p/main.rs" --extern base="$out/libbase.rlib" -L dependency="$deps" \
        --extern tikv_jemallocator="$(echo "$deps"/libtikv_jemallocator-*.rlib)" -o "$out/snapshot"
    rustc +1.95.0 "${flags[@]}" --test "$p/main.rs" --extern base="$out/libbase.rlib" \
        -L dependency="$deps" --extern tikv_jemallocator="$(echo "$deps"/libtikv_jemallocator-*.rlib)" \
        -o "$out/tests"
    "$out/tests" --test-threads=1
done
