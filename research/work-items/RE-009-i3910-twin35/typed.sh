#!/bin/bash
# MIT. Reuse the exact dependency artifacts of the locked restore build.
set -euo pipefail
d=$1
p=$(cd "$(dirname "$0")" && pwd)
deps="$d/target/release/deps"
for mode in parse time msg; do
  mkdir -p "$d/$mode"
  rustc +1.95.0 --edition=2024 -C opt-level=3 -C codegen-units=8 \
      -C overflow-checks=yes -C lto=thin -C save-temps -L "dependency=$deps" \
      --extern anyhow="$(echo "$deps"/libanyhow-*.rlib)" \
      --extern tikv_jemallocator="$(echo "$deps"/libtikv_jemallocator-*.rlib)" \
      -L "native=$(echo "$d"/target/release/build/tikv-jemalloc-sys-*/out/lib)" \
      --cfg "$mode" "$p/probe.rs" --out-dir "$d/$mode"
  nm -SC "$d/$mode/probe" | grep -E 'drop_in_place<.*(ParseIntError|SystemTimeError|MessageError)|anyhow::error::object_' |cut -c1-190
done
