#!/bin/bash
set -euo pipefail
p="$(dirname "$0")"
t="$PWD/work/sysvec12-${1:?build suffix required}"
deps="$t/release/deps"
args=()
for lib in tikv_jemallocator node115_archive_block alloy_primitives; do
    files=("$deps"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
mkdir "$t/maps"
rustc +1.95.0 --edition=2024 --crate-name map_probe -C opt-level=3 -C overflow-checks=no \
  -C codegen-units=2 -L "dependency=$deps" "${args[@]}" --emit=obj --out-dir "$t/maps" "$p/maps.rs"
