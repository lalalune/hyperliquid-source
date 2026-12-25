#!/usr/bin/env bash
set -euo pipefail
test "$(uname -sm)" = "Linux x86_64"
p=research/work-items/RE-009-i3910-modern43
z=research/work-items/RE-009-i3910-zstd43
out=$(realpath -m "$1")
pinned=$(realpath "$2")
native=$(realpath "$3")
mkdir -p "$out"
export TMPDIR="$out"
src=${CODEC_ROOT:-.}/src/node115-db/src/block_reader/block_contents
xx=src/node115-db/vendor/twox-hash-2.1.5
current=src/node115-db/vendor/zstd-sys-2.2.0+zstd.1.6.0/zstd/lib
echo "0d8f5a6157ff2460f72c9b77e32e045ed1738f12fc5d60833e528d303fe8b40c  $pinned/libzstd.a"|sha256sum --status -c -
echo "e13021f285d0aef118e92a4c0782075915b62c69f1923f3a7b2dd54d412a53a7  $native"|sha256sum --status -c -
uname -sm
grep Cpus_allowed_list /proc/self/status
g++ --version|head -1
rustc --version
python3 -V
sha256sum "$src/zstd.rs" "$src"/zstd/*.rs "$z"/{cases,expected}.txt "$p"/{harness.rs,reference.cc}
sha256sum "$pinned/libzstd.a" "$native" | sed 's,  .*/,  ,'
g++ -std=c++17 -O2 -I"$pinned/zstd/lib" "$p/reference.cc" "$pinned/libzstd.a" -o "$out/original"
g++ -std=c++17 -O2 -I"$current" "$p/reference.cc" "$native" -o "$out/current"
rustc --edition 2024 --crate-name node115_block_handle_codec --crate-type rlib src/node115-block-handle-codec/src/lib.rs -o "$out/libhandle.rlib"
rustc --edition 2021 --crate-name twox_hash --crate-type rlib --cfg 'feature="xxhash64"' "$xx/src/lib.rs" -o "$out/libtwox_hash.rlib"
mkdir -p "$out/zstd"
cp "$src/zstd.rs" "$p/harness.rs" "$out"
cp "$src"/zstd/*.rs "$out/zstd"
args=(--edition 2024 --deny warnings --extern "node115_block_handle_codec=$out/libhandle.rlib" --extern "twox_hash=$out/libtwox_hash.rlib" "$out/harness.rs")
rustc "${args[@]}" -O -C overflow-checks=yes -o "$out/driver"
rustc "${args[@]}" --test -o "$out/unit"
"$out/unit"
sha256sum "$p/dictionary.cc"
g++ -std=c++17 -O2 -I"$pinned/zstd/lib" "$p/dictionary.cc" "$pinned/libzstd.a" -o "$out/dict-old"
g++ -std=c++17 -O2 -I"$current" "$p/dictionary.cc" "$native" -o "$out/dict-new"
"$out/dict-old" "$z/cases.txt"
"$out/dict-new" "$z/cases.txt"
cat "$p/dump.rs" >> "$out/zstd/sequences.rs"
rustc "${args[@]}" --test -o "$out/tables"
ROWS="$out/tables.tsv" "$out/tables" write_generated_rows
sha256sum "$out/tables.tsv" | sed 's,  .*/,  ,'
lib="$pinned/zstd/lib"
sha256sum "$lib/decompress/huf_decompress.c" "$lib/../LICENSE" | sed 's,  .*/,  ,'
gcc -O3 -ffunction-sections -fdata-sections -fPIC -m64 -I"$lib" -I"$lib/common" -I"$lib/legacy" \
  -fmerge-all-constants -fvisibility=hidden -DZSTD_LIB_DEPRECATED=0 -DXXH_PRIVATE_API= \
  -DZSTDLIB_VISIBILITY= -DZDICTLIB_VISIBILITY= -DZSTDERRORLIB_VISIBILITY= -DZSTD_LEGACY_SUPPORT=1 \
  -DHUF_DISABLE_FAST_DECODE -c "$lib/decompress/huf_decompress.c" -o "$out/fallback.o"
g++ -std=c++17 -O2 -I"$lib" "$p/reference.cc" "$out/fallback.o" "$pinned/libzstd.a" -o "$out/fallback"
