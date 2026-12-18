#!/bin/bash
set -eu
p=$(dirname "$0")
harness=research/work-items/RE-007-node115-dex-registry-identity-batch-4/harness
cargo +1.95.0 build --manifest-path "$harness/Cargo.toml" --target-dir "$1" --release --locked --offline -j4
d=$1/release/deps
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=16 --crate-type=rlib --out-dir "$1" research/work-items/RE-012-info-amount-chain-115/amount.rs
out=$1/borrowed
mkdir -p "$out"
pkg=src/node-runtime/vendor/rmp-0.8.15
if ! test -d "$out/src";then cp -r "$pkg/src" "$pkg/README.md" "$out/";fi
for f in mod str uint; do sed -E '/^pub fn write_(map_len|array_len|str|uint)</i #[inline(never)]' "$pkg/src/encode/$f.rs" >"$out/src/encode/$f.rs";done
rustc +1.95.0 --crate-name rmp --crate-type rlib --edition=2024 --cfg 'feature="std"' -O -Coverflow-checks=yes -Cembed-bitcode=yes --out-dir "$out" -L "dependency=$d" --extern "num_traits=$(echo "$d"/libnum_traits-*.rlib)" "$out/src/lib.rs"
args=(--extern "rmp=$out/librmp.rlib")
for lib in byteorder serde; do args+=(--extern "$lib=$(echo "$d"/lib$lib-*.rlib)");done
rustc +1.95.0 --crate-name rmp_serde --crate-type rlib --edition=2021 -O -Coverflow-checks=yes -Cembed-bitcode=yes --out-dir "$out" -L "dependency=$d" "${args[@]}" src/node-runtime/vendor/rmp-serde-1.3.0/src/lib.rs
args=(--extern "rmp_serde=$out/librmp_serde.rlib")
for lib in impl_serde serde serde_json tikv_jemallocator; do args+=(--extern "$lib=$(echo "$d"/lib$lib-*.rlib)");done
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=16 -Csave-temps -Clto=thin -Clinker=true --out-dir "$out" -L "dependency=$d" -L "dependency=$out" "${args[@]}" --extern "amount=$1/libamount.rlib" "$p/replies.rs"
deps=$1/release/deps
args=()
for lib in impl_serde serde rmp_serde serde_json tikv_jemallocator; do
    files=("$deps"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
mkdir -p "$1/standard"
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=16 \
    -Cllvm-args=-import-instr-limit=100 -Csave-temps -Clto=thin -Clinker=true \
    --out-dir "$1/standard" -L "dependency=$deps" "${args[@]}" --extern "amount=$1/libamount.rlib" "$p/replies.rs"
