#!/usr/bin/env bash
set -eu
deps=$1/x86_64-unknown-linux-gnu/release/deps
out=$2
mkdir "$out"
libs=("$deps"/libtikv_jemallocator-*.rlib)
test "${#libs[@]}" = 1 && test -f "${libs[0]}" || exit 1
rustc +1.95.0 --edition=2024 --target x86_64-unknown-linux-gnu -O -Coverflow-checks=yes \
    -Clto=thin -Ccodegen-units="${3:-3}" -Csave-temps -Cllvm-args=-threads=3 -Adead_code --out-dir "$out" \
    -L dependency="$deps" --extern tikv_jemallocator="${libs[0]}" "$(dirname "$0")/clone17.rs"
