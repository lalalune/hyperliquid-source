#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
deps="$1/release/deps"
out="$2"
mkdir -p "$out"
allocator=("$deps"/libtikv_jemallocator-*.rlib)
test "${#allocator[@]}" = 1
args=(-Ldependency="$deps" --extern "tikv_jemallocator=${allocator[0]}" --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1)
rustc +1.95.0 "${args[@]}" -Clto=thin -Csave-temps "$p/row.rs" --out-dir "$out"
rustc +1.95.0 "${args[@]}" --test "$p/row.rs" -o "$out/tests"
"$out/tests" --test-threads=1
