#!/usr/bin/env bash
set -euo pipefail
test "$(uname -sm)" = "Linux x86_64"
p=research/work-items/RE-009-i3910-ssthash45
out=$(realpath -m "$1")
b=$(realpath "$2")/debug/build
mkdir -p "$out"
export TMPDIR="$out"
v=src/node115-db/vendor
r="$v/librocksdb-sys-0.11.0+8.1.1"
libs=("$b"/librocksdb-sys-*/out/librocksdb.a "$b"/librocksdb-sys-*/out/libsnappy.a
  "$b"/libz-sys-*/out/lib/libz.a /usr/lib/x86_64-linux-gnu/libbz2.a
  "$b"/lz4-sys-*/out/liblz4.a "$b"/zstd-sys-*/out/libzstd.a)
test "${#libs[@]}" -eq 6
uname -sm
grep Cpus_allowed_list /proc/self/status
g++ --version|head -1
sha256sum "${libs[@]}"|sed 's,  .*/,  ,'
sha256sum "$p/reference.cc"
g++ -std=c++17 -O2 -DNDEBUG -msse2 -I"$r/rocksdb" -I"$r/rocksdb/include" -I"$r" -I"$r/snappy" \
  -I"$v/lz4-sys-1.11.1+lz4-1.10.0/liblz4/lib" -I"$v/zstd-sys-2.2.0+zstd.1.6.0/zstd/lib" \
  -I"$v/libz-sys-1.1.33/src/zlib" -I"$v/bzip2-sys-0.1.13+1.0.8/bzip2-1.0.8" \
  -DSNAPPY=1 -DLZ4=1 -DZSTD=1 -DZLIB=1 -DBZIP2=1 -DOS_LINUX \
  -DROCKSDB_PLATFORM_POSIX -DROCKSDB_LIB_IO_POSIX -DROCKSDB_SUPPORT_THREAD_LOCAL \
  "$p/reference.cc" "${libs[@]}" -lpthread -ldl -o "$out/reference"
(cd "$out" && ./reference)
