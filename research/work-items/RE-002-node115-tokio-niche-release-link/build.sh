#!/bin/bash
set -euo pipefail
d=$1
j=$2
out=$3
mkdir -p "$out"
tokio=("$d"/libtokio-*.rlib)
allocator=("$j"/libtikv_jemallocator-*.rlib)
test "${#tokio[@]}" = 1
test "${#allocator[@]}" = 1
rustc +1.95.0 --edition=2024 --crate-type=rlib --crate-name owner -C opt-level=3 \
  -C overflow-checks=yes -C embed-bitcode=yes --out-dir "$out" "$(dirname "$0")/owner.rs"
rustc +1.95.0 --extern "owner=$out/libowner.rlib" --edition=2024 --crate-name queueprobe -C opt-level=3 -C codegen-units=16 -C overflow-checks=yes \
  -C save-temps --out-dir "$out" -L "dependency=$d" -L "dependency=$j" -C lto=thin \
  --extern "tokio=${tokio[0]}" --extern "tikv_jemallocator=${allocator[0]}" "$(dirname "$0")/probe.rs"
