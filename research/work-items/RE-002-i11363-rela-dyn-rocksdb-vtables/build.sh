#!/usr/bin/env bash
# MIT. Compile the vendored RocksDB 8.1.1 and Snappy C++ sources with GCC 13.3 and archive them.
# Offline, no cargo, no registry: flags follow librocksdb-sys 0.11.0+8.1.1 build.rs for a release
# x86-64 Linux build with the snappy, lz4, zstd, zlib and bzip2 features.
# usage: build.sh OUT_DIR [JOBS]
set -euo pipefail
root=$(cd "$(dirname "$0")/../../.." && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd) jobs=${2:-8}
v=$root/src/node115-db/vendor
src=$v/librocksdb-sys-0.11.0+8.1.1
one() { ls -d "$v"/$1 | head -1; }
zlib=$(dirname "$(find "$(one 'libz-sys-*')" -name zlib.h -path '*zlib/*' | sort | head -1)")
lz4=$(dirname "$(find "$(one 'lz4-sys-*')" -name lz4.h | sort | head -1)")
zstd=$(dirname "$(find "$(one 'zstd-sys-*')" -name zstd.h -path '*lib/zstd.h' | sort | head -1)")
bz2=$(dirname "$(find "$(one 'bzip2-sys-*')" -name bzlib.h | sort | head -1)")
base="-O3 -ffunction-sections -fdata-sections -fPIC -m64 -w -DNDEBUG=1"
rdb="$base -std=c++17 -msse2 -Irocksdb/include/ -Irocksdb/ -Irocksdb/third-party/gtest-1.8.1/fused-src/ -Isnappy/ -I$lz4 -I$zstd -I$zlib -I$bz2 -I.
 -DSNAPPY=1 -DLZ4=1 -DZSTD=1 -DZLIB=1 -DBZIP2=1 -DOS_LINUX -DROCKSDB_PLATFORM_POSIX -DROCKSDB_LIB_IO_POSIX -DROCKSDB_SUPPORT_THREAD_LOCAL"
snap="$base -std=c++11 -Isnappy/ -I."
cd "$src"
mkdir -p "$out/rocksdb" "$out/snappy"
# Members carry an index prefix so that equal file names in two directories stay distinct.
{ grep -v '^util/build_version.cc$' rocksdb_lib_sources.txt | sed 's#^ *##; /^$/d; s#^#rocksdb/#'; echo build_version.cc; } |
  awk '{n=split($0,p,"/"); b=p[n]; sub(/\.cc$/,"",b); printf "%s %04d-%s.o\n",$0,NR,b}' > "$out/rocksdb.list"
printf '%s\n' 'snappy/snappy.cc 0001-snappy.o' 'snappy/snappy-sinksource.cc 0002-snappy-sinksource.o' \
  'snappy/snappy-c.cc 0003-snappy-c.o' > "$out/snappy.list"
g++ --version | head -1
xargs -P "$jobs" -L1 sh -c 'g++ '"$(echo $rdb)"' -c "$0" -o "'"$out"'/rocksdb/$1"' < "$out/rocksdb.list"
xargs -P 3 -L1 sh -c 'g++ '"$(echo $snap)"' -c "$0" -o "'"$out"'/snappy/$1"' < "$out/snappy.list"
rm -f "$out/librocksdb.a" "$out/libsnappy.a"
(cd "$out/rocksdb" && ar crsD ../librocksdb.a $(awk '{print $2}' ../rocksdb.list))
(cd "$out/snappy" && ar crsD ../libsnappy.a $(awk '{print $2}' ../snappy.list))
sha256sum "$out/librocksdb.a" "$out/libsnappy.a" | sed "s#$out/##"
