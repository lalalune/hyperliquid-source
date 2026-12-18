#!/usr/bin/env bash
set -eu
base=$1
out=$2
mkdir "$out"
units=8
case "${3:-}" in
    text|string|u64)
        units=5
        cp "$(dirname "$0")"/variant.rs "$out/main.rs"
        if [ "$3" = string ]; then sed -i 's/Option<Text>/Option<String>/' "$out/main.rs"; fi
        if [ "$3" = u64 ]; then sed -i 's/Option<Text>/Option<u64>/' "$out/main.rs"; fi
        ;;
    *) cp "$(dirname "$0")"/limits.rs "$out/main.rs";;
esac
if [ "${3:-}" = u32 ]; then
    sed -i 's/type Limit = Option<NonZeroU64>;/type Limit = Option<u32>;/;s/hint::black_box, num::NonZeroU64/hint::black_box/' "$out/main.rs"
fi
d=$base/x86_64-unknown-linux-gnu/release/deps
one() { test "$#" = 1 && test -f "$1" && echo "$1"; }
rustc +1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes -A dead_code \
    -L dependency="$base/release/deps" -L dependency="$d" \
    --extern serde="$(one "$d"/libserde-*.rlib)" --out-dir "$out" --crate-name limits -Clto=thin -Ccodegen-units="$units" \
    -Csave-temps -Cllvm-args=-threads=4 \
    --extern tikv_jemallocator="$(one "$d"/libtikv_jemallocator-*.rlib)" \
    --extern rmp_serde="$(one "$d"/librmp_serde-*.rlib)" "$out/main.rs"
