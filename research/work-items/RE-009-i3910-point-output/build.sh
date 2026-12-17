#!/bin/bash
set -euo pipefail
# Reuse the point task probe staging with two fresh target trees.
# Run ../RE-009-i3910-point-task/build.sh a and b first.
for suffix in a b; do
  t="$PWD/work/point-task-$suffix"
  export CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR="$PWD/work/output-$suffix"
  export ROCKSDB_LIB_DIR="$t/lib" SNAPPY_LIB_DIR="$t/lib" ROCKSDB_STATIC=1 SNAPPY_STATIC=1
  export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all -C link-arg=-Wl,--emit-relocs"
  cargo +1.95.0 rustc --bin block-join --offline --locked --release \
    --manifest-path "$t/probe/Cargo.toml" -- -C codegen-units=2 -C opt-level=3 \
    -C llvm-args=-inline-threshold=215
  bin="$CARGO_TARGET_DIR/release/block-join"
  tag=$(find "$CARGO_TARGET_DIR/release/deps" -name 'block_join-*' -samefile "$bin" -printf '%f\n')
  mkdir "$CARGO_TARGET_DIR/objects"
  cp "$CARGO_TARGET_DIR"/release/deps/"$tag".block_join.*.rcgu.o "$CARGO_TARGET_DIR/objects/"
done
