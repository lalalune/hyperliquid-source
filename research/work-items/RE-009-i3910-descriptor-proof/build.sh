#!/usr/bin/env bash
# Static node #115 evidence. No executable is linked or run.
set -euo pipefail
v=$(cd "$1/src/node115-db/vendor" && pwd)
mkdir -p "$2"
out=$(cd "$2" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
export TMPDIR=$out
cd "$v/librocksdb-sys-0.11.0+8.1.1"
flags=(-O3 -ffunction-sections -fdata-sections -fPIC -m64 -w -DNDEBUG=1
       -std=c++17 -msse2 -Irocksdb/include/ -Irocksdb/ -Irocksdb/third-party/gtest-1.8.1/fused-src/ -Isnappy/
       -I"$v/lz4-sys-1.11.1+lz4-1.10.0/liblz4/lib" -I"$v/zstd-sys-2.2.0+zstd.1.6.0/zstd/lib"
       -I"$v/libz-sys-1.1.33/src/zlib" -I"$v/bzip2-sys-0.1.13+1.0.8/bzip2-1.0.8" -I.
       -DSNAPPY=1 -DLZ4=1 -DZSTD=1 -DZLIB=1 -DBZIP2=1 -DOS_LINUX
       -DROCKSDB_PLATFORM_POSIX -DROCKSDB_LIB_IO_POSIX -DROCKSDB_SUPPORT_THREAD_LOCAL)
g++ --version | head -1
for unit in util/status env/env table/format cache/cache_key table/block_based/block_based_table_factory options/cf_options options/db_options db/column_family db/db_impl/db_impl options/options db/db_impl/db_impl_open db/c; do
  obj=$(basename "$unit").o
  sha256sum "rocksdb/$unit.cc"
  g++ "${flags[@]}" -c "rocksdb/$unit.cc" -o "$out/$obj"
  (cd "$out" && sha256sum "$obj")
done
g++ "${flags[@]}" -c "$here/layout.cc" -o "$out/layout.o"
sed -n '164,167p' "$v/rocksdb-0.21.0/src/lib.rs" >"$out/declaration.rs"
cp "$here/check_open.rs" "$out/"
cd "$out"
rustc +1.95.0 -Vv
rustc +1.95.0 --crate-name rocksdb --crate-type=lib --edition=2021 --emit=obj -Copt-level=3 -Ccodegen-units=1 check_open.rs -o check_open.o
sha256sum layout.o declaration.rs check_open.o
cat "$here/check_open.rs" "$here/allocator.rs" >thin.rs
rustc +1.95.0 --crate-name rocksdb --crate-type=staticlib --edition=2021 -Copt-level=3 -Ccodegen-units=1 -Clto=thin thin.rs -o minimal.a
member=$(ar t minimal.a | grep '\.rocksdb\..*cgu\.0\.rcgu\.o$')
ar p minimal.a "$member" > thin.o
sha256sum thin.o
