#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
h=research/work-items/RE-006-node115-orderbook-twap-writers/harness
cargo +1.95.0 build --manifest-path "$h/Cargo.toml" --target-dir "$1" --release --locked --offline -j2
d=$1/release/deps
q=$1/buffered-deps
out=$1/buffered
mkdir -p "$q" "$out"
cp -RT src/node115-db/vendor/rmp-0.8.14 "$q/rmp"
cp -RT src/node-runtime/vendor/rmp-serde-1.3.0/src "$q/src"
cp src/node-runtime/vendor/rmp-serde-1.3.0/README.md "$q/"
# Apply the same inline hint to map and array headers.
sed -i -E '/^pub fn write_(map|array)_len</i #[inline(always)]' "$q/rmp/src/encode/mod.rs"
sed -i 's/^struct FallibleWriter/pub struct FallibleWriter/' "$q/src/encode.rs"
sed -i '98s/inline/inline(always)/' "$q/rmp/src/marker.rs"
sed -i '/^fn write_marker</i #[inline(always)]' "$q/rmp/src/encode/mod.rs"
one() { test "$#" = 1 && test -f "$1" && echo "$1"; }
flags=(--edition=2021 -O -Coverflow-checks=yes -L "dependency=$d")
libs=(--crate-type=rlib -Cembed-bitcode=yes --out-dir "$q" --extern byteorder="$(one "$d"/libbyteorder-*.rlib)")
rustc +1.95.0 "${flags[@]}" "${libs[@]}" --crate-name rmp --cfg 'feature="std"' \
    --extern num_traits="$(one "$d"/libnum_traits-*.rlib)" --extern paste="$(one "$d"/libpaste-*.so)" "$q/rmp/src/lib.rs"
shared=(--extern rmp="$q/librmp.rlib" --extern serde="$(one "$d"/libserde-*.rlib)")
rustc +1.95.0 "${flags[@]}" "${libs[@]}" "${shared[@]}" --crate-name rmp_serde "$q/src/lib.rs"
rustc +1.95.0 -L "dependency=$q" "${flags[@]}" "${shared[@]}" --crate-name seq \
    --extern rmp_serde="$q/librmp_serde.rlib" --extern tikv_jemallocator="$(one "$d"/libtikv_jemallocator-*.rlib)" \
    -Ccodegen-units=8 -Cllvm-args=-import-instr-limit=100 -Cpasses=codegenprepare \
    -Cllvm-args=-threads=2 --emit=obj -Clto=thin -Clinker=true --out-dir "$out" "$p/../RE-001-node115-abci-nested-response/pair.rs"
