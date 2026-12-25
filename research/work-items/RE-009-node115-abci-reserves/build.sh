#!/usr/bin/env bash
set -euo pipefail
d=$1/rowlib/release/deps
j=$1/jem/release/deps
flags=(+1.95.0 --edition=2021 -O -Coverflow-checks=yes -Csymbol-mangling-version=v0
       -Cembed-bitcode=yes -L dependency="$d")
rustc "${flags[@]}" --cfg 'feature="std"' --crate-name rmp --crate-type rlib \
    --extern paste="$(echo "$d"/libpaste-*.so)" --extern num_traits="$(echo "$d"/libnum_traits-*.rlib)" \
    --extern byteorder="$(echo "$d"/libbyteorder-*.rlib)" rmplib/src/lib.rs
flags+=(--extern serde="$(echo "$d"/libserde-*.rlib)" --extern rmp=librmp.rlib)
rustc "${flags[@]}" --crate-name rmp_serde --crate-type rlib \
    --extern byteorder="$(echo "$d"/libbyteorder-*.rlib)" rmp/src/lib.rs
flags+=(-L dependency="$j" -L dependency=. --extern chrono="$(echo "$d"/libchrono-*.rlib)"
       --extern rmp_serde=librmp_serde.rlib -Ccodegen-units=16)
rustc "${flags[@]}" --crate-name base_l1map --crate-type rlib iter.rs
rustc "${flags[@]}" --crate-name app --crate-type rlib --extern base_l1map=libbase_l1map.rlib model.rs
flags+=(--crate-name out --extern app=libapp.rlib
       --extern tikv_jemallocator="$(echo "$j"/libtikv_jemallocator-*.rlib)")
rustc "${flags[@]}" -Clto=thin --emit=obj -Cllvm-args=-threads=2 main.rs
if [ "$2" = test ]; then
    rustc "${flags[@]}" --test -o tests main.rs
    ./tests --test-threads=1 --quiet
fi
