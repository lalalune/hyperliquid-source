#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-i3910-blocks41
native=$(realpath "$1")
out=$(realpath -m "$2")
test "$(uname -sm)" = "Linux x86_64"
mkdir "$out"
export TMPDIR="$out"
src="$PWD/src/node115-db/vendor"
r="$src/librocksdb-sys-0.11.0+8.1.1"
flags=(-std=c++17 -DNDEBUG=1 -O2 -msse2 -I"$r/rocksdb/include" -I"$r/rocksdb" -I"$r/snappy" -I"$r"
 -I"$src/lz4-sys-1.11.1+lz4-1.10.0/liblz4/lib" -I"$src/zstd-sys-2.2.0+zstd.1.6.0/zstd/lib"
 -I"$src/libz-sys-1.1.33/src/zlib" -I"$src/bzip2-sys-0.1.13+1.0.8/bzip2-1.0.8"
 -DSNAPPY=1 -DLZ4=1 -DZSTD=1 -DZLIB=1 -DBZIP2=1 -DOS_LINUX
 -DROCKSDB_PLATFORM_POSIX -DROCKSDB_LIB_IO_POSIX -DROCKSDB_SUPPORT_THREAD_LOCAL)
gcc --version | head -1
g++ --version | head -1
sha256sum "$p/reference.cc"
(cd "$src" && sha256sum librocksdb-sys-*/rocksdb/{util/compression.h,include/rocksdb/compression_type.h,table/{format.h,format.cc,block_fetcher.cc}} lz4-sys-*/liblz4/lib/lz4.{h,c})
cd "$out"
build="$native/debug/build"
rocks=("$build"/librocksdb-sys-*/out/librocksdb.a)
other=("$build"/librocksdb-sys-*/out/libsnappy.a "$build"/zstd-sys-*/out/libzstd.a /usr/lib/x86_64-linux-gnu/libbz2.a "$build"/libz-sys-*/out/lib/libz.a)
lz4=("$build"/lz4-sys-*/out/liblz4.a)
test "${#rocks[@]}" -eq 1 && test "${#other[@]}" -eq 4 && test "${#lz4[@]}" -eq 1
sha256sum "${rocks[@]}" "${other[@]}" "${lz4[@]}" | sed -E 's,  .*/,  ,'
g++ "${flags[@]}" -c "$OLDPWD/$p/reference.cc" -o reference.o
g++ -o current reference.o "${rocks[@]}" "${other[@]}" "${lz4[@]}" -lpthread -ldl
./current current-data > current.txt
echo "57d27b317e207b10f69f5e75494119e391a96f48861ae870d1da6edac98ca900  $3" | sha256sum -c -
tar xzf "$3" lz4-sys-1.9.4/liblz4/lib
for file in lz4 lz4hc; do
    gcc -O3 -fPIC -ffunction-sections -fdata-sections -c lz4-sys-1.9.4/liblz4/lib/"$file.c" -o "$file.o"
done
g++ -o target-codec reference.o "${rocks[@]}" "${other[@]}" lz4.o lz4hc.o -lpthread -ldl
./target-codec pinned-data > pinned.txt
sha256sum lz4-sys-1.9.4/liblz4/lib/lz4{,hc}.{c,h} current.txt pinned.txt
cmp current.txt pinned.txt
