#!/usr/bin/env bash
set -eu
out=$1
d=$2
mkdir -p "$out"
# Keep the file release logic local to the comparison, including flush.
sed '/pub(crate) fn flush/i\    #[inline(always)]' src/node115-base/src/liner.rs > "$out/liner.rs"
sed "s|../../../src/|$PWD/src/|g" "$(dirname "$0")/main.rs" > "$out/main.rs"
rustc +1.95.0 --crate-name driver --edition=2024 -C opt-level=3 -C overflow-checks=yes \
    -C lto=thin -C codegen-units=2 -C llvm-args=-import-instr-limit=0 -C save-temps \
    --out-dir "$out" -L "dependency=$d" \
    --extern "chrono=$(echo "$d"/libchrono-*.rlib)" \
    --extern "anyhow=$(echo "$d"/libanyhow-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" \
    --extern "node115_base=$(echo "$d"/libnode115_base-*.rlib)" "$out/main.rs"
