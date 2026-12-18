#!/usr/bin/env bash
set -eu
base=$1
out=$2
mode=$3
d=$base/x86_64-unknown-linux-gnu/release/deps
one() { test "$#" = 1 && test -f "$1" && echo "$1"; }
mkdir "$out"
cp "$(dirname "$0")/main.rs" "$out/main.rs"
flags=(--remap-path-prefix="$out"=pairs --edition=2021 --target x86_64-unknown-linux-gnu
       -Copt-level=3 -Coverflow-checks=yes -L dependency="$base/release/deps" -L dependency="$d"
       --extern serde="$(one "$d"/libserde-*.rlib)" --out-dir "$out")
cp -r src/node115-db/vendor/rmp-0.8.14 "$out/rmp"
sed -i '/^fn write_marker/i#[inline]' "$out/rmp/src/encode/mod.rs"
rustc +1.95.0 "${flags[@]}" --crate-name rmp --crate-type rlib -Cembed-bitcode=yes \
    --cfg 'feature="std"' --cfg 'feature="default"' \
    --extern byteorder="$(one "$d"/libbyteorder-*.rlib)" \
    --extern num_traits="$(one "$d"/libnum_traits-*.rlib)" \
    --extern paste="$(one "$base"/release/deps/libpaste-*.so)" "$out/rmp/src/lib.rs"
flags+=(-L dependency="$out" --extern rmp="$out/librmp.rlib")
cp -r src/node-runtime/vendor/rmp-serde-1.3.0/{src,README.md} "$out/"
enc=$out/src/encode.rs
# Keep all source lines, including the checked-add location, at their original numbers.
sed -i '525,544s/^    fn end(/    #[inline(never)] fn end(/' "$enc"
if [ "$mode" != normal ]; then
    sed -i 's/^    fn from(se: /    #[inline(always)] fn from(se: /' "$enc"
fi
case "$mode" in
    pairs|normal) ;;
    tuple) sed -i '/^struct Pair(String, String);/{s/.*/type Pair = (String, String);/;}' "$out/main.rs"
           sed -i '/^#\[derive(Serialize)\]$/{N;/type Pair/s/^.*\n//;P;D;}' "$out/main.rs";;
    scalar) sed -i 's/quote_token: Index/quote_token: u64/' "$out/main.rs";;
    small) sed -i "/^    let mut blocks:/,/black_box(blocks);/d" "$out/main.rs";;
    *) exit 2 ;;
esac
rustc +1.95.0 "${flags[@]}" --crate-name rmp_serde --crate-type rlib -Cembed-bitcode=yes \
    --extern byteorder="$(one "$d"/libbyteorder-*.rlib)" "$out"/src/lib.rs
rustc +1.95.0 "${flags[@]}" --crate-name pairs -Clto=thin -Ccodegen-units=3 -A dead_code \
    -Csave-temps -Cllvm-args=-threads=4 \
    --extern tikv_jemallocator="$(one "$d"/libtikv_jemallocator-*.rlib)" \
    --extern rmp_serde="$out/librmp_serde.rlib" "$out/main.rs"
