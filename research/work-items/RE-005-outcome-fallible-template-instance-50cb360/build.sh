#!/usr/bin/env bash
set -euo pipefail
# Adapted from RE-005-i3912-named-outcomes/build.sh.
base=$1
root=$2
mkdir "$root"
for mode in first repeat marker vec tree children; do
out="$root/$mode"
d=$base/x86_64-unknown-linux-gnu/release/deps
one() { test "$#" = 1 && test -f "$1" && echo "$1"; }
mkdir "$out"
cp "$(dirname "$0")/main.rs" "$out/main.rs"
flags=(--remap-path-prefix="$out"=pairs --edition=2021 --target x86_64-unknown-linux-gnu
       -Copt-level=3 -Coverflow-checks=yes -L dependency="$base/release/deps" -L dependency="$d"
       --extern serde="$(one "$d"/libserde-*.rlib)" --out-dir "$out")
cp -r src/node115-db/vendor/rmp-0.8.14 "$out/rmp"
if [[ $mode == marker ]]; then
    sed -i "/^fn write_marker/i#[inline(always)]" "$out/rmp/src/encode/mod.rs"
fi
sed -i "/^pub fn write_map_len</i#[inline(always)]" "$out/rmp/src/encode/mod.rs"
if [[ $mode != children ]]; then
sed -i "/^pub fn write_str</i#[inline(never)]" "$out/rmp/src/encode/str.rs"
sed -i "/^pub fn write_uint</i#[inline(never)]" "$out/rmp/src/encode/uint.rs"
sed -i "/^pub fn write_array_len</i#[inline(never)]" "$out/rmp/src/encode/mod.rs"
fi
rustc +1.95.0 "${flags[@]}" --crate-name rmp --crate-type rlib -Cembed-bitcode=yes \
    --cfg 'feature="std"' --cfg 'feature="default"' \
    --extern byteorder="$(one "$d"/libbyteorder-*.rlib)" \
    --extern num_traits="$(one "$d"/libnum_traits-*.rlib)" \
    --extern paste="$(one "$base"/release/deps/libpaste-*.so)" "$out/rmp/src/lib.rs"
flags+=(-L dependency="$out" --extern rmp="$out/librmp.rlib")
cp -r src/node-runtime/vendor/rmp-serde-1.3.0/{src,README.md} "$out/"
enc=$out/src/encode.rs
if [[ $mode == children ]]; then
    sed -i "760s/fn collect_seq/#[inline(never)] fn collect_seq/;704s/fn serialize_tuple/#[inline(always)] fn serialize_tuple/" "$enc"
fi
sed -i "740s/fn serialize_struct/#[inline(always)] fn serialize_struct/" "$enc"
sed -i "s/^struct FallibleWriter/pub struct FallibleWriter/" "$enc"
sed -i '335s/fn end/#[inline(never)] fn end/' "$enc"
sed -i '319s/fn serialize_element/#[inline(always)] fn serialize_element/' "$enc"
# Keep all source lines, including the checked-add location, at their original numbers.
sed -i '525,544s/^    fn end(/    #[inline(never)] fn end(/' "$enc"
sed -i 's/^    fn from(se: /    #[inline(always)] fn from(se: /' "$enc"
case "$mode" in
    vec) sed -i 's/rmp_serde::encode::FallibleWriter/Vec<u8>/' "$out/main.rs" ;;
    tree) sed -i 's/UnvalidatedCollection<L1Map/UnvalidatedCollection<BTreeMap/g' "$out/main.rs" ;;
esac
rustc +1.95.0 "${flags[@]}" --crate-name rmp_serde --crate-type rlib -Cembed-bitcode=yes \
    --extern byteorder="$(one "$d"/libbyteorder-*.rlib)" "$out"/src/lib.rs
rustc +1.95.0 "${flags[@]}" --crate-name pairs -Clto=thin -Ccodegen-units=3 -A dead_code \
    -Csave-temps -Cllvm-args=-threads=4 \
    --extern tikv_jemallocator="$(one "$d"/libtikv_jemallocator-*.rlib)" \
    --extern rmp_serde="$out/librmp_serde.rlib" "$out/main.rs"
done
