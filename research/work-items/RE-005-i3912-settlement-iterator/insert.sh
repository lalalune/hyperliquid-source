#!/usr/bin/env bash
set -eu
deps=$1/x86_64-unknown-linux-gnu/release/deps
out=$2
mkdir "$out"
flags=()
if [ "${3:-}" != control ]; then
    flags+=(-Cllvm-args=-import-instr-limit=250)
fi
libs=("$deps"/libtikv_jemallocator-*.rlib)
test "${#libs[@]}" = 1 && test -f "${libs[0]}" || exit 1
rustc +1.95.0 --edition=2024 --target x86_64-unknown-linux-gnu -O -Coverflow-checks=yes \
    -Clto=thin -Ccodegen-units=3 -Csave-temps -Cllvm-args=-threads=4 --out-dir "$out" \
    -L dependency="$deps" --extern tikv_jemallocator="${libs[0]}" "${flags[@]}" "$(dirname "$0")/insert.rs"
