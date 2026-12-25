#!/usr/bin/env bash
# One native archive set, deterministic synthetic file identities.
set -euo pipefail
test "$(uname -sm)" = "Linux x86_64"
p=$(cd "$(dirname "$0")" && pwd)
native=$(realpath "$1")
out=$(realpath -m "$2")
mkdir "$out"
export TMPDIR="$out" LC_ALL=C
src="$PWD/src/node115-db/vendor"
r="$src/librocksdb-sys-0.11.0+8.1.1"
g++ --version |head -1
(cd "$p" && sha256sum reference.cc sequences.cc native.sh)
(cd "$r/rocksdb" && sha256sum include/rocksdb/{table,table_properties}.h db/{dbformat.cc,lookup_key.h} table/{block_based/{block.cc,block.h,index_builder.h,block_builder.cc,block_based_table_reader.cc,block_based_table_reader_impl.h,block_based_table_builder.cc,uncompression_dict_reader.cc,reader_common.cc},meta_blocks.cc,format.cc,sst_file_reader.cc,sst_file_writer.cc,block_fetcher.cc} util/compression.h)
b="$native/debug/build"
libs=("$b"/librocksdb-sys-*/out/librocksdb.a "$b"/librocksdb-sys-*/out/libsnappy.a
  "$b"/libz-sys-*/out/lib/libz.a /usr/lib/x86_64-linux-gnu/libbz2.a)
current=("$b"/lz4-sys-*/out/liblz4.a "$b"/zstd-sys-*/out/libzstd.a)
test "${#libs[@]}" -eq 4 && test "${#current[@]}" -eq 2
sha256sum "${libs[@]}" "${current[@]}"|sed 's,  .*/,  ,'
cd "$out"
g++ -std=c++17 -O2 -DNDEBUG -msse2 -I"$r/rocksdb" -I"$r/rocksdb/include" -I"$r" -I"$r/snappy" \
  -I"$src/lz4-sys-1.11.1+lz4-1.10.0/liblz4/lib" -I"$src/zstd-sys-2.2.0+zstd.1.6.0/zstd/lib" \
  -I"$src/libz-sys-1.1.33/src/zlib" -I"$src/bzip2-sys-0.1.13+1.0.8/bzip2-1.0.8" \
  -DSNAPPY=1 -DLZ4=1 -DZSTD=1 -DZLIB=1 -DBZIP2=1 -DOS_LINUX \
  -DROCKSDB_PLATFORM_POSIX -DROCKSDB_LIB_IO_POSIX -DROCKSDB_SUPPORT_THREAD_LOCAL \
  -c "$p/reference.cc" -o probe.o
g++ -Wl,--wrap=_ZN7rocksdb6DBImpl19GenerateDbSessionIdB5cxx11EPNS_3EnvE \
  probe.o "${libs[@]}" "${current[@]}" -lpthread -ldl -o native
g++ -std=c++17 -O2 -DNDEBUG -msse2 -I"$r/rocksdb" -I"$r/rocksdb/include" -I"$r" -I"$r/snappy" \
  -I"$src/lz4-sys-1.11.1+lz4-1.10.0/liblz4/lib" -I"$src/zstd-sys-2.2.0+zstd.1.6.0/zstd/lib" \
  -I"$src/libz-sys-1.1.33/src/zlib" -I"$src/bzip2-sys-0.1.13+1.0.8/bzip2-1.0.8" \
  -DSNAPPY=1 -DLZ4=1 -DZSTD=1 -DZLIB=1 -DBZIP2=1 -DOS_LINUX \
  -DROCKSDB_PLATFORM_POSIX -DROCKSDB_LIB_IO_POSIX -DROCKSDB_SUPPORT_THREAD_LOCAL \
  -c "$p/sequences.cc" -o seq.o
g++ seq.o "${libs[@]}" "${current[@]}" -lpthread -ldl -o sequences
for d in run1 run2; do
  mkdir "$d"
  (cd "$d"; ../native >observations.log; ../sequences >sequences.txt)
done
for f in fixtures.txt entries.txt lookups.txt sequences.txt observations.log; do
  cmp "run1/$f" "run2/$f"
  (cd run1; sha256sum "$f")
done
cat run1/observations.log
