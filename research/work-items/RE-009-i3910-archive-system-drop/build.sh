#!/bin/bash
set -euo pipefail
t="$PWD/${1:?fresh path under work}"
mkdir "$t"
mkdir "$t/lib"
ar rcs "$t/lib/librocksdb.a"
ar rcs "$t/lib/libsnappy.a"
export CARGO_TARGET_DIR="$t" CARGO_BUILD_JOBS=3
export ROCKSDB_LIB_DIR="$t/lib" SNAPPY_LIB_DIR="$t/lib" ROCKSDB_STATIC=1 SNAPPY_STATIC=1
export RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all -C link-arg=-Wl,--emit-relocs"
cargo +1.95.0 rustc --bin block-join --offline --locked --release \
  --manifest-path research/work-items/RE-009-node115-archive-value-ownership/Cargo.toml -- -C save-temps
