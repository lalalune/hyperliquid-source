#!/usr/bin/env bash
# From repository root. Use a fresh output directory for each build.
set -euo pipefail
src=research/work-items/RE-009-i3923-exchange-locus-u-tracker-115/probe
mkdir "$1"
export CARGO_TARGET_DIR="$PWD/$1"
RUSTFLAGS=-Csave-temps cargo +1.95.0 build --manifest-path "$src/Cargo.toml" --lib --release --offline --locked -j4
deps="$CARGO_TARGET_DIR/release/deps"
args=()
for lib in serde rmp_serde locus_u_tracker; do
    files=("$deps"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=2 \
    -Csave-temps -Clto=thin -Clinker=true --out-dir "$1" -L "dependency=$deps" \
    "${args[@]}" "$(dirname "$0")/take.rs"

# The target calls serialize_newtype_struct out of line. Retain only that
# boundary in a build-local copy of the vendored serializer.
packet=$(dirname "$0")
out="$CARGO_TARGET_DIR/stamp"
mkdir "$out"
cp -R src/node-runtime/vendor/rmp-serde-1.3.0/{src,README.md} "$out/"
sed -i '/^    fn serialize_newtype_struct<T: ?Sized + serde::Serialize>/i\    #[inline(never)]' "$out/src/encode.rs"
test "$(grep -c 'fn serialize_newtype_struct<T: ?Sized + serde::Serialize>' "$out/src/encode.rs")" = 1
args=()
for lib in serde rmp byteorder; do
    files=("$deps"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
flags=(--edition=2021 -O -Coverflow-checks=yes --out-dir "$out" -L "dependency=$deps")
rustc +1.95.0 "${flags[@]}" -Cembed-bitcode=yes --crate-type=rlib --crate-name rmp_serde \
    "${args[@]}" "$out/src/lib.rs"
rustc +1.95.0 "${flags[@]}" -Cembed-bitcode=yes --crate-type=rlib --crate-name chrono \
    --cfg 'feature="serde"' --cfg 'feature="std"' --cfg 'feature="alloc"' \
    --extern "num_traits=$(echo "$deps"/libnum_traits-*.rlib)" "${args[@]}" \
    src/node115-base/vendor/chrono-0.4.38/src/lib.rs
rustc +1.95.0 "${flags[@]}" -Cembed-bitcode=yes --crate-type=rlib \
    "${args[@]}" --extern "chrono=$out/libchrono.rlib" "$packet/locus.rs"
rustc +1.95.0 "${flags[@]}" -L "dependency=$out" -Ccodegen-units=4 -Csave-temps -Clto=thin -Clinker=true \
    "${args[@]}" --extern "rmp_serde=$out/librmp_serde.rlib" --extern "locus=$out/liblocus.rlib" "$packet/driver.rs"

# Borrowed sink. Retain the three rmp boundaries visible in the two variants.
out="$CARGO_TARGET_DIR/borrow"
mkdir "$out"
cp -R src/node-runtime/vendor/rmp-0.8.15/{src,README.md} "$out/"
sed -i '/^pub fn write_str</i\#[inline(never)]' "$out/src/encode/str.rs"
sed -i -E '/^pub fn write_(map_len|array_len)</i\#[inline(never)]' "$out/src/encode/mod.rs"
flags=(-O -Coverflow-checks=yes --out-dir "$out" -L "dependency=$deps")
rustc +1.95.0 "${flags[@]}" --edition=2024 -Cembed-bitcode=yes --crate-name rmp --crate-type=rlib \
    --cfg 'feature="std"' --extern "num_traits=$(echo "$deps"/libnum_traits-*.rlib)" "$out/src/lib.rs"
rustc +1.95.0 "${flags[@]}" --edition=2021 -Cembed-bitcode=yes --crate-type=rlib --crate-name rmp_serde \
    --extern "rmp=$out/librmp.rlib" --extern "byteorder=$(echo "$deps"/libbyteorder-*.rlib)" \
    --extern "serde=$(echo "$deps"/libserde-*.rlib)" src/node-runtime/vendor/rmp-serde-1.3.0/src/lib.rs
for units in 4 8; do
    mkdir "$out/$units"
    rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units="$units" \
        -Csave-temps -Clto=thin -Clinker=true --out-dir "$out/$units" \
        -L "dependency=$deps" -L "dependency=$CARGO_TARGET_DIR/stamp" -L "dependency=$out" \
        --extern "serde=$(echo "$deps"/libserde-*.rlib)" --extern "locus=$CARGO_TARGET_DIR/stamp/liblocus.rlib" \
        --extern "rmp_serde=$out/librmp_serde.rlib" "$packet/borrow.rs"
done
