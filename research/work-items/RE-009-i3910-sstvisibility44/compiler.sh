#!/usr/bin/env bash
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
v=$(realpath "$1/src/node115-db/vendor")
out=$(realpath -m "$2")
mkdir "$out"
export LC_ALL=C TMPDIR="$out"
g++ --version |head -1
(cd "$p" && sha256sum compiler.sh objects.py sections.json)
cd "$v/librocksdb-sys-0.11.0+8.1.1"
flags=(-O3 -ffunction-sections -fdata-sections -fPIC -m64 -w -DNDEBUG=1
  -std=c++17 -msse2 -Irocksdb/include/ -Irocksdb/ -Irocksdb/third-party/gtest-1.8.1/fused-src/ -Isnappy/
  -I"$v/lz4-sys-1.11.1+lz4-1.10.0/liblz4/lib" -I"$v/zstd-sys-2.2.0+zstd.1.6.0/zstd/lib"
  -I"$v/libz-sys-1.1.33/src/zlib" -I"$v/bzip2-sys-0.1.13+1.0.8/bzip2-1.0.8" -I.
  -DSNAPPY=1 -DLZ4=1 -DZSTD=1 -DZLIB=1 -DBZIP2=1 -DOS_LINUX
  -DROCKSDB_PLATFORM_POSIX -DROCKSDB_LIB_IO_POSIX -DROCKSDB_SUPPORT_THREAD_LOCAL)
for unit in db/{dbformat,range_tombstone_fragmenter,table_cache} table/get_context util/comparator \
            table/block_based/{block,block_based_table_builder,block_based_table_reader};do
  sha256sum "rocksdb/$unit.cc"
  g++ "${flags[@]}" -c "rocksdb/$unit.cc" -o "$out/${unit##*/}.o"
done
cd "$out"
sha256sum *.o
python3 -B "$p/objects.py" "$out" >objects.json
sha256sum objects.json
