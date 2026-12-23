#!/usr/bin/env bash
# From the checkout root. Use an empty output directory beneath work/.
set -euo pipefail
p=$(dirname "$0")
out=$1
target=x86_64-unknown-linux-gnu
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true RAYON_NUM_THREADS=1
rustc +1.95.0 -vV
cargo +1.95.0 build --offline --locked --release --manifest-path "$p/Cargo.toml" \
  --target "$target" --target-dir "$out" -p entry_probe
d="$out/$target/release/deps"
obj="$out/objects"
mkdir -p "$obj"
rust=(rustc +1.95.0 --edition=2021 --target "$target" -O -Coverflow-checks=yes)
"${rust[@]}" --crate-type rlib -Clinker-plugin-lto \
  research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs --out-dir "$obj"
db=("$d"/librevm_database-*.rlib)
test "${#db[@]}" = 1
"${rust[@]}" -Csave-temps -Clto=thin -Ccodegen-units=2 -Clinker=true \
  -L "dependency=$d" -L "dependency=$out/release/deps" \
  --extern "jem_abi=$obj/libjem_abi.rlib" --extern "revm_database=${db[0]}" \
  --out-dir "$obj" "$p/entry.rs"
