#!/usr/bin/env bash
set -eu
base=$1
out=$2
d=$base/x86_64-unknown-linux-gnu/release/deps
src=$(dirname "$0")/pair.rs
mkdir "$out"
vendor=src/node-runtime/vendor/rmp-serde-1.3.0
cp -r "$vendor"/src "$out"/
cp "$vendor"/README.md "$out"/
if [ "${3-}" = required ]; then
    sed 's/Option<String>/String/g' "$src" >"$out/required.rs"
    src="$out/required.rs"
fi
if [ "${3-}" != plain ]; then
    grep -q 'fn serialize_element' <(sed -n '319p' "$out"/src/encode.rs)
    sed -i '319i\    #[inline(always)]' "$out"/src/encode.rs
fi
one() {
    test "$#" = 1 && test -f "$1" || exit 1
    echo "$1"
}
flags=(--edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes
       -L dependency="$base/release/deps" -L dependency="$d"
       --extern serde="$(one "$d"/libserde-*.rlib)" --out-dir "$out")
mkdir "$out/rmp"
cp -r src/node115-db/vendor/rmp-0.8.14/{src,README.md} "$out/rmp/"
if [ "${3-}" != control ] && [ "${3-}" != plain ]; then
    sed -i '/^pub fn write_array_len/i#[inline(always)]' "$out/rmp/src/encode/mod.rs"
fi
rustc +1.95.0 "${flags[@]}" --crate-name rmp --crate-type rlib -Cembed-bitcode=yes \
    --cfg 'feature="std"' --extern paste="$(one "$base"/release/deps/libpaste-*.so)" \
    --extern num_traits="$(one "$d"/libnum_traits-*.rlib)" \
    --extern byteorder="$(one "$d"/libbyteorder-*.rlib)" "$out"/rmp/src/lib.rs
rustc +1.95.0 "${flags[@]}" --crate-name rmp_serde --crate-type rlib -Cembed-bitcode=yes \
    --extern byteorder="$(one "$d"/libbyteorder-*.rlib)" \
    --extern rmp="$out/librmp.rlib" "$out"/src/lib.rs
rustc +1.95.0 "${flags[@]}" -L dependency="$out" --crate-name oracle_pair -Clto=thin -Ccodegen-units=4 \
    -Csave-temps -Cllvm-args=-threads=4 \
    --extern tikv_jemallocator="$(one "$d"/libtikv_jemallocator-*.rlib)" \
    --extern rmp_serde="$out"/librmp_serde.rlib "$src"
