#!/usr/bin/env bash
# Usage: build.sh OUTPUT_DIRECTORY
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$1
rm -rf "$out/objects"
mkdir -p "$out/objects"
flags=(+1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=true)
rustc "${flags[@]}" --crate-name root --out-dir "$out" "$here/../RE-002-node115-elf-root-maps/root.rs"
rustc "${flags[@]}" -Clto=thin -Ccodegen-units=16 --extern "root=$out/libroot.rlib" \
    --emit=obj --out-dir "$out/objects" "$here/maps.rs"
rustc "${flags[@]}" --test --extern "root=$out/libroot.rlib" -o "$out/maps-test" "$here/maps.rs"
