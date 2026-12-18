#!/usr/bin/env bash
set -eu
# Use the unmodified locked dependencies from the LiquidateAction control build.
base=$1
out=$2
src=$(dirname "$0")/asset_set.rs
d=$base/x86_64-unknown-linux-gnu/release/deps
mkdir "$out"
if [ "${3-}" = scalar ]; then
    sed -e '/^#\[derive/d' -e 's/struct Asset(u32);/type Asset = u32;/' \
        -e 's/\.map(|a| a.0)/.copied()/' "$src" >"$out/scalar.rs"
    src=$out/scalar.rs
fi
one() {
    test "$#" = 1 && test -f "$1" || exit 1
    echo "$1"
}
rustc +1.95.0 --edition=2021 --crate-name set10 --target x86_64-unknown-linux-gnu \
    -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=3 -Csave-temps \
    -Cllvm-args=-threads=4 -L dependency="$base/release/deps" -L dependency="$d" \
    --extern tikv_jemallocator="$(one "$d"/libtikv_jemallocator-*.rlib)" \
    --extern serde="$(one "$d"/libserde-*.rlib)" \
    --extern rmp_serde="$(one "$d"/librmp_serde-*.rlib)" --out-dir "$out" "$src"
