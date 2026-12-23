#!/usr/bin/env bash
# Run in a fresh private directory with main.rs and a staged rmp-serde.
set -euo pipefail
deps=$1/lib/release/deps
dec=$1/dec/release/deps
jem=$1/jem/release/deps
flags=(+1.95.0 --edition=2021 -O -Coverflow-checks=yes -Csymbol-mangling-version=v0
       -Cembed-bitcode=yes -L dependency="$deps" --extern serde="$(echo "$deps"/libserde-*.rlib)"
       --extern rmp="$(echo "$deps"/librmp-*.rlib)")
rustc "${flags[@]}" --extern byteorder="$(echo "$deps"/libbyteorder-*.rlib)" \
    --crate-name rmp_serde --crate-type rlib rmp/src/lib.rs
flags+=(-L dependency="$jem" -L dependency="$dec" -L dependency=. --crate-name out
        --extern rmp_serde=librmp_serde.rlib
        --extern tikv_jemallocator="$(echo "$jem"/libtikv_jemallocator-*.rlib)"
        --extern rust_decimal="$(echo "$dec"/librust_decimal-*.rlib)")
if [ "$2" = i ]; then
    mode=(-Ccodegen-units=16 --emit=obj)
else
    # Preserve the objects after ThinLTO imports from rust_decimal.
    mode=(-Ccodegen-units=8 -Csave-temps)
fi
rustc "${flags[@]}" "${mode[@]}" -Clto=thin -Cllvm-args=-threads=2 main.rs
if [ "$3" = test ]; then
    rustc "${flags[@]}" --test -o tests main.rs
    ./tests --test-threads=1 --quiet
fi
