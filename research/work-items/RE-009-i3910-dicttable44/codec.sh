#!/usr/bin/env bash
# Rebuild 1.5.6 Zstd and 1.9.4 LZ4 from offline crate files.
set -euo pipefail
script=$(realpath "$1")
cache=$(realpath "$2")
out=$(realpath -m "$3")
mkdir "$out"
export TMPDIR="$out" LC_ALL=C
cd "$out"
echo "57d27b317e207b10f69f5e75494119e391a96f48861ae870d1da6edac98ca900  $cache/lz4-sys-1.9.4.crate" | sha256sum --status -c -
echo "b310e074ab0f5fbc603705ca9662f9088dea98d1c6e812ac97c0a74cae6fee20  $script" | sha256sum --status -c -
bash "$script" "$cache/zstd-sys-2.0.13+zstd.1.5.6.crate" "$out/z156"
tar xzf "$cache/lz4-sys-1.9.4.crate" lz4-sys-1.9.4/liblz4/lib
for f in lz4 lz4hc; do
  gcc -O3 -fPIC -ffunction-sections -fdata-sections -c "lz4-sys-1.9.4/liblz4/lib/$f.c" -o "$f.o"
done
sha256sum lz4-sys-1.9.4/liblz4/lib/lz4{,hc}.{c,h} lz4.o lz4hc.o
