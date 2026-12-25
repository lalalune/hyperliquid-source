#!/usr/bin/env bash
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
src=$(realpath "$1/src/node115-db/vendor")
native=$(realpath "$2")
z=$(realpath "$3")
shared=$(realpath "$4")
out=$(realpath -m "$5")
mkdir "$out"
export TMPDIR="$out" LC_ALL=C
cd "$out"
r="$src/librocksdb-sys-0.11.0+8.1.1"
g++ --version|head -1
echo "0d8f5a6157ff2460f72c9b77e32e045ed1738f12fc5d60833e528d303fe8b40c  $z/libzstd.a"|sha256sum --status -c -
sed '/^static void negatives/,$d' "$shared" >common.h
echo "98096d9abdcc35ebfff6fc32651b074c51409ba8f72f5c907758ed65d98170ad  common.h"|sha256sum --status -c -
b="$native/debug/build"
libs=("$b"/librocksdb-sys-*/out/librocksdb.a "$b"/librocksdb-sys-*/out/libsnappy.a
  "$b"/libz-sys-*/out/lib/libz.a /usr/lib/x86_64-linux-gnu/libbz2.a
  "$b"/lz4-sys-*/out/liblz4.a "$z/libzstd.a")
sha256sum "${libs[@]}" |sed 's,  .*/,  ,'
g++ -std=c++17 -O2 -DNDEBUG -msse2 -I. -I"$r/rocksdb" -I"$r/rocksdb/include" -I"$r" -I"$r/snappy" \
  -I"$src/lz4-sys-1.11.1+lz4-1.10.0/liblz4/lib" -I"$z/zstd/lib" \
  -I"$src/libz-sys-1.1.33/src/zlib" -I"$src/bzip2-sys-0.1.13+1.0.8/bzip2-1.0.8" \
  -DSNAPPY=1 -DLZ4=1 -DZSTD=1 -DZLIB=1 -DBZIP2=1 -DOS_LINUX \
  -DROCKSDB_PLATFORM_POSIX -DROCKSDB_LIB_IO_POSIX -DROCKSDB_SUPPORT_THREAD_LOCAL \
  -c "$p/sst.cc" -o probe.o
g++ -Wl,--wrap=_ZN7rocksdb6DBImpl19GenerateDbSessionIdB5cxx11EPNS_3EnvE \
  -Wl,--wrap=ZSTD_compress_usingCDict -Wl,--wrap=ZSTD_compress_usingDict \
  -Wl,--wrap=ZSTD_decompress_usingDict -Wl,--wrap=LZ4_setStreamDecode \
  -Wl,--wrap=LZ4_decompress_safe_continue -Wl,--wrap=ZDICT_trainFromBuffer \
  -Wl,--wrap=ZDICT_finalizeDictionary probe.o "${libs[@]}" -lpthread -ldl -o table
./table
sha256sum fixtures.txt trained.txt negative.txt
