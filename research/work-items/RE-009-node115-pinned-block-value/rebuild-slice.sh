#!/usr/bin/env bash
set -euo pipefail
# Rebuild the public C binding in isolation. The admission probe uses the full library.
probe=$(realpath "$(dirname "$0")/pins.c")
target=$(realpath "$1")
archive=$(realpath "$2")
compiler=${PIN_CXX:-g++}
version=librocksdb-sys-0.11.0+8.1.1
echo "d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e  $archive" | sha256sum -c -
"$compiler" --version | head -1
src=$(mktemp -d "$target/c-bindings.XXXXXXXX")
trap 'rm -rf "$src"' EXIT
tar -xzf "$archive" -C "$src" "$version/rocksdb"
cd "$src/$version"
sha256sum rocksdb/db/c.cc
"$compiler" -std=c++17 -O3 -fPIC -ffunction-sections -fdata-sections -msse2 \
    -DNDEBUG=1 -DOS_LINUX -DROCKSDB_PLATFORM_POSIX -DROCKSDB_LIB_IO_POSIX \
    -Irocksdb/include -Irocksdb -c rocksdb/db/c.cc -o "$target/pin-c.o"
cc -std=c11 -O2 -Wall -Wextra -Werror -Irocksdb/include -c "$probe" -o "$target/pins.o"
c++ "$target/pins.o" "$ROCKSDB_LIB_DIR/librocksdb.a" "$SNAPPY_LIB_DIR/libsnappy.a" \
    -pthread -ldl -lzstd -lz -llz4 -lbz2 -o "$target/check-pins"
"$target/check-pins" "$src/empty-db"
