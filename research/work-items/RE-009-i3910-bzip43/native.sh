#!/usr/bin/env bash
set -euo pipefail
# Use the existing offline archive set described in blocks41/native.log.
p=research/work-items/RE-009-i3910-bzip43
q=research/work-items/RE-009-i3910-blocks41
test "$(uname -sm)" = "Linux x86_64"
out=$(realpath -m "$2")
mkdir "$out"
export TMPDIR="$out"
src="$PWD/src/node115-db/vendor"
r="$src/librocksdb-sys-0.11.0+8.1.1"
bz="$src/bzip2-sys-0.1.13+1.0.8/bzip2-1.0.8"
build="$(realpath "$1")/debug/build"
libs=("$build"/librocksdb-sys-*/out/librocksdb.a "$build"/librocksdb-sys-*/out/libsnappy.a
      "$build"/zstd-sys-*/out/libzstd.a "$build"/libz-sys-*/out/lib/libz.a "$build"/lz4-sys-*/out/liblz4.a)
test "${#libs[@]}" -eq 5
flags=(-std=c++17 -DNDEBUG=1 -O2 -msse2 -I"$r/rocksdb/include" -I"$r/rocksdb" -I"$r/snappy" -I"$r"
 -I"$src/lz4-sys-1.11.1+lz4-1.10.0/liblz4/lib" -I"$src/zstd-sys-2.2.0+zstd.1.6.0/zstd/lib"
 -I"$src/libz-sys-1.1.33/src/zlib" -I"$bz" -I"$out"
 -DSNAPPY=1 -DLZ4=1 -DZSTD=1 -DZLIB=1 -DBZIP2=1 -DOS_LINUX
 -DROCKSDB_PLATFORM_POSIX -DROCKSDB_LIB_IO_POSIX -DROCKSDB_SUPPORT_THREAD_LOCAL)
uname -sm
grep Cpus_allowed_list /proc/self/status
gcc --version | head -1
g++ --version | head -1
sha256sum "$p/reference.cc" "$q/reference.cc"
sha256sum "${libs[@]}" | sed -E 's,  .*/,  ,' > "$out/libraries.txt"
cat "$out/libraries.txt"
while IFS= read -r entry; do grep -Fqx "$entry" "$q/native.log"; done < "$out/libraries.txt"
sed '/^static bool decode/,$d' "$q/reference.cc" > "$out/save.h"
g++ "${flags[@]}" -c "$p/reference.cc" -o "$out/reference.o"
cd "$out"
(cd "$bz" && sha256sum bzlib.c compress.c decompress.c blocksort.c randtable.c crctable.c huffman.c bzlib_private.h bzlib.h)
for unit in bzlib compress decompress blocksort randtable crctable huffman; do
  gcc -O2 -fPIC -c "$bz/$unit.c" -o "$unit.o"
done
gcc -shared -o libtestbz.so bzlib.o compress.o decompress.o blocksort.o randtable.o crctable.o huffman.o
ar cr libtestbz.a bzlib.o compress.o decompress.o blocksort.o randtable.o crctable.o huffman.o
g++ -o reference reference.o "${libs[@]}" libtestbz.a -lpthread -ldl
./reference original > expected.txt
./reference repeated > repeat.txt
cmp expected.txt repeat.txt
sha256sum libtestbz.a libtestbz.so expected.txt repeat.txt
