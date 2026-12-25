#!/bin/sh
# Run at repository root with an isolated target for the Rust receipt test.
set -eu
p=research/work-items/RE-009-i3910-native-receipt
header=src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb/include
build="${CARGO_TARGET_DIR:?use the receipt build directory}/debug/build"
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
c++ -std=c++17 -O2 -Wall -Wextra -Werror "-I$header" "$p/options.cc" \
    "$build"/librocksdb-sys-*/out/librocksdb.a \
    "$build"/librocksdb-sys-*/out/libsnappy.a \
    "$build"/lz4-sys-*/out/liblz4.a "$build"/zstd-sys-*/out/libzstd.a \
    -l:libbz2.so.1.0 "$build"/libz-sys-*/out/lib/libz.a \
    -lpthread -ldl -o "$out/layout"
"$out/layout"
