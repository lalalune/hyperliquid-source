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
rustc +1.95.0 --edition=2024 --crate-name sizeprobe -C opt-level=3 -C codegen-units=16 -C overflow-checks=yes \
  -C save-temps --out-dir "$out" -L "dependency=$d" -L "dependency=$j" -C lto=thin -C llvm-args=-import-instr-limit=125 -C llvm-args=-inline-cold-callsite-threshold=75 \
  --extern "tokio=${tokio[0]}" --extern "tikv_jemallocator=${allocator[0]}" "$(dirname "$0")/../RE-002-node115-tokio-paired-layouts-link/probe.rs"
