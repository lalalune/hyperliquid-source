#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-i3910-blocks41
native=$(realpath "$1")
out=$(realpath "$2")
deps=$(realpath "$3")
export TMPDIR="$out"
lib=("$deps"/libnode115_db-*.rlib)
test "${#lib[@]}" -eq 1
sha256sum "$p"/vectors.{cc,rs}
rustc +1.95.0 --edition 2024 -O -Coverflow-checks=yes --extern node115_db="${lib[0]}" -L "dependency=$deps" "$p/vectors.rs" -o "$out/reader"
g++ -O2 -std=c++17 -I"$out/lz4-sys-1.9.4/liblz4/lib" "$p/vectors.cc" "$out"/lz4{,hc}.o -o "$out/v194"
g++ -O2 -std=c++17 -Isrc/node115-db/vendor/lz4-sys-1.11.1+lz4-1.10.0/liblz4/lib \
    "$p/vectors.cc" "$native"/debug/build/lz4-sys-*/out/liblz4.a -o "$out/v110"
for source in "$out/v194" "$out/v110"; do
    "$source" | "$out/reader"
done
