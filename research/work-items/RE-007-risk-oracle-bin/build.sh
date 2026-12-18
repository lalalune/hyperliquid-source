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
rustc +1.95.0 "${args[@]}" -Ccodegen-units=4 -Clto=thin -Csave-temps --out-dir "$out" "$p/oracle.rs"
rustc +1.95.0 "${args[@]}" -Ccodegen-units=4 --test "$p/oracle.rs" -o "$out/tests"
"$out/tests" --test-threads=1
