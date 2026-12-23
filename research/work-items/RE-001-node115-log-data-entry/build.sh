#!/bin/bash
set -eu
p=$(dirname "$0")
h=research/work-items/RE-006-node115-orderbook-twap-writers/harness
a=research/work-items/RE-011-node115-evm-block-writers/harness
cargo +1.95.0 build --manifest-path "$h/Cargo.toml" --target-dir "$1" --release --locked --offline -j2
cargo +1.95.0 build --manifest-path "$a/Cargo.toml" -p evm_ser_wire --target-dir "$1/alloy" --release --locked --offline -j2
d=$1/release/deps
a=$1/alloy/release/deps
q=$1/map-deps
out=$1/map
mkdir -p "$q" "$out"
cp -RT src/node-runtime/vendor/rmp-serde-1.3.0/src "$q/src"
cp src/node-runtime/vendor/rmp-serde-1.3.0/README.md "$q/"
sed -i 's/^struct FallibleWriter/pub struct FallibleWriter/' "$q/src/encode.rs"
one() { test "$#" = 1 && test -f "$1" && echo "$1"; }
flags=(--edition=2021 -O -Coverflow-checks=yes)
rlib=(--crate-type=rlib -Cembed-bitcode=yes --out-dir "$q")
rustc +1.95.0 "${flags[@]}" "${rlib[@]}" --crate-name bytefmt -L "dependency=$a" \
    --extern const_hex="$(one "$a"/libconst_hex-*.rlib)" "$p/hex.rs"
cp -RT src/node115-db/vendor/rmp-0.8.14 "$q/rmp"
sed -i '/^fn write_marker/i#[inline(always)]' "$q/rmp/src/encode/mod.rs"
rustc +1.95.0 "${flags[@]}" "${rlib[@]}" --crate-name rmp --cfg 'feature="std"' -L "dependency=$d" \
    --extern num_traits="$(one "$d"/libnum_traits-*.rlib)" --extern paste="$(one "$d"/libpaste-*.so)" \
    --extern byteorder="$(one "$d"/libbyteorder-*.rlib)" "$q/rmp/src/lib.rs"
shared=(--extern rmp="$q/librmp.rlib" --extern serde="$(one "$a"/libserde-*.rlib)" -L "dependency=$a" -L "dependency=$d")
rustc +1.95.0 "${flags[@]}" "${rlib[@]}" "${shared[@]}" --crate-name rmp_serde \
    --extern byteorder="$(one "$d"/libbyteorder-*.rlib)" "$q/src/lib.rs"
rustc +1.95.0 "${flags[@]}" "${shared[@]}" -L "dependency=$q" --crate-name pair \
    --extern rmp_serde="$q/librmp_serde.rlib" --extern bytefmt="$q/libbytefmt.rlib" \
    --extern alloy_primitives="$(one "$a"/liballoy_primitives-*.rlib)" \
    --extern tikv_jemallocator="$(one "$d"/libtikv_jemallocator-*.rlib)" \
    -Ccodegen-units=3 -Cllvm-args=-import-instr-limit=100 -Cllvm-args=-threads=2 \
    --emit=obj -Clto=thin -Clinker=true --out-dir "$out" "$p/pair.rs"
