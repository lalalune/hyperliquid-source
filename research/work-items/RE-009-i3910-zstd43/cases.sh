#!/usr/bin/env bash
# Existing matching debug archives provide ordinary DB dependencies.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
native=$(realpath "$1")
out=$(realpath "$2")
zlib=$(realpath "$3")
export LC_ALL=C TMPDIR="$out"
src="$PWD/src/node115-db/vendor"
r="$src/librocksdb-sys-0.11.0+8.1.1"
ref="$PWD/research/work-items/RE-009-i3910-blocks41/reference.cc"
echo "2b655494726ae571c952f4a38a73cff195d1a65186aeeb5775b7a8cb5c3fd270  $ref" | sha256sum --status -c -
echo "8b70e7a7df205e92a1a4cd9aaae7898dac0aa555503cc0a649494d0d60e7651d  $zlib" | sha256sum --status -c -
g++ --version|head -1
(cd "$p" && sha256sum native.sh cases.sh build.sh reference.cc)
sha256sum "$ref" "$zlib" | sed 's,  .*/,  ,'
(cd "$r/rocksdb" && sha256sum util/compression.h include/rocksdb/{compression_type.h,status.h} table/{format.h,format.cc,block_fetcher.cc,block_based/block_based_table_reader.cc})
cd "$out"
tar xzf "$zlib" libz-sys-1.1.22/src/zlib
z16="$src/zstd-sys-2.2.0+zstd.1.6.0/zstd/lib"
flags=(-std=c++17 -DNDEBUG=1 -O3 -ffunction-sections -fdata-sections -fPIC -m64 -msse2
 -I"$r/rocksdb/include" -I"$r/rocksdb" -I"$r/snappy" -I"$r" -I"$out"
 -I"$src/lz4-sys-1.11.1+lz4-1.10.0/liblz4/lib"
 -I"$out/libz-sys-1.1.22/src/zlib" -I"$src/bzip2-sys-0.1.13+1.0.8/bzip2-1.0.8"
 -DSNAPPY=1 -DLZ4=1 -DZSTD=1 -DZLIB=1 -DBZIP2=1 -DOS_LINUX
 -DROCKSDB_PLATFORM_POSIX -DROCKSDB_LIB_IO_POSIX -DROCKSDB_SUPPORT_THREAD_LOCAL)
b="$native/debug/build"
libs=("$b"/librocksdb-sys-*/out/librocksdb.a "$b"/librocksdb-sys-*/out/libsnappy.a
 "$b"/libz-sys-*/out/lib/libz.a /usr/lib/x86_64-linux-gnu/libbz2.a "$b"/lz4-sys-*/out/liblz4.a)
zlib16=("$b"/zstd-sys-*/out/libzstd.a)
test "${#libs[@]}" -eq 5 && test "${#zlib16[@]}" -eq 1
sha256sum "${libs[@]}" "${zlib16[@]}"|sed 's,  .*/,  ,'
# Keep the original two-key SST writer, disable index compression, set
# dictionary sampling only for the separate dictionary tests.
sed '/^static bool decode(/,$d
/^  table.format_version =/a\  table.enable_index_compression = false;
 /^  writer.compression = tag;/a\  writer.compression_opts.max_dict_bytes = sample_bytes;
' "$ref" > fixture.inc
sha256sum fixture.inc
for k in pinned current;do
  if test "$k" = pinned;then includes="$out/z156/zstd/lib";zstd="$out/z156/libzstd.a";
  else includes="$z16";zstd="$zlib16";fi
  g++ "${flags[@]}" -I"$includes" -c "$r/rocksdb/table/format.cc" -o "$k-format.o"
  for name in UncompressBlockData UncompressSerializedBlock;do
    symbol=$(nm -S "$k-format.o" | awk -v f="$name" '$3=="T" && index($4,f) {print $4}')
    objcopy --dump-section ".text.$symbol=$k-$name.bin" "$k-format.o" tmp.o
  done
  sha256sum "$k"-Uncompress*.bin
  echo "f8b94b6f17fb929fb4921b6c2a9d9aad2625a0430f97c5229015364a4f5dae6d  $k-UncompressBlockData.bin" | sha256sum -c --status -
  echo "c3ae9fb016594f18c6861a62ac4bf2a54153e7c5ac5aa92f4185bc961fc12833  $k-UncompressSerializedBlock.bin" | sha256sum -c --status -
  g++ "${flags[@]}" -I"$includes" -c "$p/reference.cc" -o "$k.o"
  g++ -Wl,--wrap=ZSTD_decompress_usingDict -Wl,--wrap=ZSTD_decompress_usingDDict \
    "$k.o" "$k-format.o" "${libs[@]}" "$zstd" -lpthread -ldl -o "$k"
  "./$k" "$k-data" > "$k.txt"
  grep '^sst ' "$k.txt" > "$k-sst.txt"
  sha256sum "$k.txt" "$k-sst.txt"
done
for what in pinned current;do
  other=pinned
  if test "$what" = pinned;then other=current;fi
  "./$what" "$other-data" cross > "$what-cross.log"
  sha256sum "$what-cross.log"
done
cmp pinned-sst.txt current-sst.txt
cmp pinned.txt current.txt
