#!/usr/bin/env bash
# Build compiler objects only. No fixture execution.
set -euo pipefail
unset CARGO_ENCODED_RUSTFLAGS
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
mkdir "${1:?supply a fresh directory}"
export CARGO_TARGET_DIR="$(cd "$1" && pwd)"
p=research/work-items
v="$p/RE-009-node115-archive-value-ownership"
m="$p/RE-009-i3910-archive-cleanup"
rustc +1.95.0 -Vv
sha256sum "$v"/Cargo.{toml,lock} "$m"/maps.rs "$p"/RE-009-node115-archive-joins/probe.rs \
  src/node115-db/archive-block/{lib,checked,wire,async_reader}.rs
mkdir "$CARGO_TARGET_DIR"/{lib,maps}
export ROCKSDB_LIB_DIR="$CARGO_TARGET_DIR/lib" ROCKSDB_STATIC=1
export SNAPPY_LIB_DIR="$ROCKSDB_LIB_DIR" SNAPPY_STATIC=1
ar rcs "$ROCKSDB_LIB_DIR/librocksdb.a"
ar rcs "$SNAPPY_LIB_DIR/libsnappy.a"
export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all"
cargo +1.95.0 build --offline --locked --release --bin block-join --manifest-path "$v/Cargo.toml"
deps="$CARGO_TARGET_DIR/release/deps"
args=()
for lib in tikv_jemallocator node115_archive_block alloy_primitives; do
    files=("$deps"/lib"$lib"-*.rlib)
    [[ ${#files[@]} -eq 1 && -f ${files[0]} ]]
    args+=(--extern "$lib=${files[0]}")
done
rustc +1.95.0 --edition=2024 --crate-name map_probe -C opt-level=3 -C overflow-checks=no \
  -C codegen-units=2 -L "dependency=$deps" "${args[@]}" --emit=obj \
  --out-dir "$CARGO_TARGET_DIR/maps" "$m/maps.rs"
echo "Finished object build"
