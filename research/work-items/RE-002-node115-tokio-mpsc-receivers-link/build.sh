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
for units in 1 16; do
  mkdir -p "$out/$units"
  rustc +1.95.0 --edition=2024 --crate-name queueprobe -C opt-level=3 -C codegen-units="$units" -C overflow-checks=yes \
    -C save-temps --out-dir "$out/$units" -L "dependency=$d" -L "dependency=$j" -C lto=thin \
    --extern "tokio=${tokio[0]}" --extern "tikv_jemallocator=${allocator[0]}" "$(dirname "$0")/probe.rs"
done
