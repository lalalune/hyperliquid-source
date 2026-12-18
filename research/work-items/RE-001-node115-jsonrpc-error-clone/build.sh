#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
h=$p/../RE-002-i3929-jsonrpsee-itoa-census/harness
out=$1
cargo +1.95.0 build --features serde_json/std --locked --offline --release -j4 \
  --manifest-path "$h/Cargo.toml" --target-dir "$out"
d=$out/release/deps
libs=()
for name in tikv_jemallocator serde_json jsonrpsee_types; do
  files=("$d"/lib"$name"-*.rlib)
  test "${#files[@]}" = 1
  libs+=(--extern "$name=${files[0]}")
done
mkdir -p "$out/obj"
RAYON_NUM_THREADS=4 rustc +1.95.0 -O -Coverflow-checks=yes --edition=2021 \
  -Ccodegen-units=2 -Clto=thin -Csave-temps -Clinker=true --out-dir "$out/obj" \
  -L "dependency=$d" "${libs[@]}" "$p/clone_rpc.rs"
