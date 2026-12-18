#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
d="$1/release/deps"
out="$2"
mkdir -p "$out"
args=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ldependency="$d")
for dep in serde rmp_serde tikv_jemallocator; do
    files=("$d"/lib"$dep"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$dep=${files[0]}")
done
rustc +1.95.0 "${args[@]}" -Ccodegen-units=2 -Clto=thin -Csave-temps --out-dir "$out" "$p/mt.rs"
rustc +1.95.0 "${args[@]}" -Ccodegen-units=2 --test "$p/mt.rs" -o "$out/tests"
"$out/tests" --test-threads=1
# Separate specialization with public function pointers for the u8 ABI.
rustc +1.95.0 "${args[@]}" -Clto=thin -Csave-temps -Ccodegen-units=1 \
    -Cllvm-args=-inlinecold-threshold=75 --out-dir "$out" "$p/fields.rs"
