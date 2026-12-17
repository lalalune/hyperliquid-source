#!/bin/bash
set -euo pipefail
d=$1
out=$2
mkdir -p "$out"
net=("$d"/libnet_utils-*.rlib)
allocator=("$d"/libtikv_jemallocator-*.rlib)
test "${#net[@]}" = 1
test "${#allocator[@]}" = 1
rustc +1.95.0 --edition=2024 -Ccodegen-units=8 -Copt-level=3 -Coverflow-checks=yes \
    --extern "tikv_jemallocator=${allocator[0]}" --extern "net_utils=${net[0]}" \
    -L "dependency=$d" --emit=obj --out-dir "$out" "$(dirname "$0")/option.rs"
