#!/bin/bash
# Build one static Rust layout probe; do not execute the resulting program.
set -euo pipefail
if test "$#" -ne 4; then
    echo "usage: bash build.sh TOKIO_DEPS ALLOCATOR_DEPS PROBE_RS OUT_DIR" >&2
    exit 2
fi
d=$1
j=$2
probe=$3
out=$4
mkdir -p "$out"
tokio=("$d"/libtokio-*.rlib)
allocator=("$j"/libtikv_jemallocator-*.rlib)
test "${#tokio[@]}" = 1
test "${#allocator[@]}" = 1
here=$(dirname "$0")
rustc +1.95.0 --edition=2024 --crate-type=rlib --crate-name owner \
  -C opt-level=3 -C overflow-checks=yes -C embed-bitcode=yes \
  --out-dir "$out" "$here/owner.rs"
rustc +1.95.0 --extern "owner=$out/libowner.rlib" --edition=2024 \
  --crate-name queueprobe -C opt-level=3 -C codegen-units=16 \
  -C overflow-checks=yes -C save-temps --out-dir "$out" \
  -L "dependency=$d" -L "dependency=$j" -C lto=thin \
  --extern "tokio=${tokio[0]}" --extern "tikv_jemallocator=${allocator[0]}" \
  "$probe"
