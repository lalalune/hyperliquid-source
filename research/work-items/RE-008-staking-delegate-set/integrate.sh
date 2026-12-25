#!/bin/bash
# SPDX-License-Identifier: MIT
# Run after build.sh. Rebuild the reader against the set-enabled ledger.
set -eu
d=$PWD/work/${1:?set build}/clock/full
cd "work/$1/policy"
rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Cllvm-args=-threads=3 \
    -Ldependency="$d/deps/release/deps" -Ccodegen-units=16 -Ldependency="$d/../base/release/deps" \
    -Crelocation-model=pie --extern p=libp.rlib --crate-type=cdylib -Clto=thin -Clinker=true \
    -Csave-temps --crate-name=reader --out-dir integrated "$d/flat.rs"
ld -r -o total.o set.o integrated/reader.reader.*.o "$d"/../thin/clock.clock.*.o \
    "$d"/../thin/clock.chrono-*.o "$d"/../thin/clock.node115_base-*.o
