#!/usr/bin/env bash
# Build the archive-index-read probe with stub native archives (nothing is linked against RocksDB code).
# Usage: build.sh OUT_DIR  (prints the deps directory that match.py reads)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
mkdir -p "$out/lib"
ar rcs "$out/lib/librocksdb.a"
ar rcs "$out/lib/libsnappy.a"
export ROCKSDB_LIB_DIR=$out/lib SNAPPY_LIB_DIR=$out/lib ROCKSDB_STATIC=1 SNAPPY_STATIC=1
export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all"
CARGO_TARGET_DIR=$out/target cargo +1.95.0 build --offline --locked --release --manifest-path "$here/Cargo.toml" >&2
echo "$out/target/release/deps"
