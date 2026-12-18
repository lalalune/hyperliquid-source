#!/usr/bin/env bash
set -eu
base=$1
out=$2
mkdir "$out"
units=3
cp "$(dirname "$0")"/set.rs "$out/main.rs"
case "${3:-full}" in
    borrow) sed -i 's/} = \*self/} = self/' "$out/main.rs" ;;
    full) ;;
    split) units=4 ;;
    *) exit 2 ;;
esac
d=$base/x86_64-unknown-linux-gnu/release/deps
one() { test "$#" = 1 && test -f "$1" && echo "$1"; }
rustc +1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu -O -Coverflow-checks=yes --crate-type rlib -Cembed-bitcode=yes --out-dir "$out" "$(dirname "$0")"/display.rs
rustc +1.95.0 --extern display="$out/libdisplay.rlib" --edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes -A dead_code \
    -L dependency="$base/release/deps" -L dependency="$d" \
    --extern serde="$(one "$d"/libserde-*.rlib)" --out-dir "$out" --crate-name profiles -Clto=thin -Ccodegen-units="$units" \
    -Csave-temps -Cllvm-args=-threads=4 \
    --extern tikv_jemallocator="$(one "$d"/libtikv_jemallocator-*.rlib)" \
    --extern rmp_serde="$(one "$d"/librmp_serde-*.rlib)" "$out/main.rs"
