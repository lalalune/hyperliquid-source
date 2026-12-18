#!/bin/bash
set -euo pipefail
p="$(dirname "$0")"
t="$PWD/work/sysvec12-${1:?fresh suffix required}"
mkdir "$t"
mkdir "$t/lib" "$t/objects"
ar rcs "$t/lib/librocksdb.a"
ar rcs "$t/lib/libsnappy.a"
export CARGO_TARGET_DIR="$t" CARGO_BUILD_JOBS=4
export ROCKSDB_LIB_DIR="$t/lib" SNAPPY_LIB_DIR="$t/lib" ROCKSDB_STATIC=1 SNAPPY_STATIC=1
export RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all -C link-arg=-Wl,--emit-relocs"
cargo +1.95.0 build --bin block-join --offline --locked --release \
  --manifest-path research/work-items/RE-009-node115-archive-value-ownership/Cargo.toml
deps="$t/release/deps"
args=()
for lib in node115_archive_block tikv_jemallocator; do
    files=("$deps"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
for threshold in 150 225; do
    rustc +1.95.0 --edition=2024 "$p/probe.rs" --crate-name sysvec \
      -C opt-level=3 -C overflow-checks=yes -C codegen-units=1 -C link-dead-code \
      -C llvm-args=-inline-threshold="$threshold" -L "dependency=$deps" "${args[@]}" \
      --emit=obj -o "$t/objects/$threshold.rcgu.o"
done
