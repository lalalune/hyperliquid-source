#!/bin/bash
set -euo pipefail
out=${1:?fresh directory in work}
mkdir "$out"
m=research/work-items/RE-010-alt-action-deserializers/harness/Cargo.toml
target=x86_64-unknown-linux-gnu
probe=$(dirname "$0")/probe.rs
src=src/node115-alt-trading-action-deserialize/src/lib.rs
rustc +1.95.0 --version
sha256sum "${m%/*}/Cargo.lock" "$probe" "$src"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD=." \
  cargo +1.95.0 build --jobs 3 --target-dir "$out/deps" --target "$target" --offline --locked \
  --release --manifest-path "$m" -p serde -p const-hex -p bytes -p chrono -p serde_json \
  -p rmp-serde -p tikv-jemallocator -p alt_u256 > "$out/build.log" 2>&1
d="$out/deps/$target/release/deps"
cfg=(--edition=2021 --target "$target" -Ldependency="$d" -Ldependency="$out/deps/release/deps"
     --remap-path-prefix="$PWD=." -Copt-level=3 -Coverflow-checks=on --out-dir "$out" -Ccodegen-units=16)
crate=node115_alt_trading_action_deserialize
libs=()
for lib in serde const_hex alt_u256 bytes chrono; do
    f=("$d"/lib"$lib"-*.rlib)
    test "${#f[@]}" = 1
    libs+=(--extern "$lib=${f[0]}")
done
rustc +1.95.0 "${cfg[@]}" "${libs[@]}" -Cembed-bitcode=yes --crate-name "$crate" --crate-type rlib "$src"
j=("$d"/libtikv_jemallocator-*.rlib)
test "${#j[@]}" = 1
rustc +1.95.0 "${cfg[@]}" --extern "$crate=$out/lib$crate.rlib" --extern "tikv_jemallocator=${j[0]}" \
    -Clto=thin -Csave-temps -Cllvm-args=-threads=3 --crate-name drop83 "$probe"
