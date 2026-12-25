#!/usr/bin/env bash
# Build Rust objects and a static-inspection ELF only. Never run the output.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
dest=${1:?give an empty scratch directory under work/}
mkdir -p "$dest"
dest=$(cd "$dest" && pwd)
mkdir "$dest/native" "$dest/input" "$dest/target"
cp "$here"/{Cargo.toml,Cargo.lock,probe.rs} "$dest/input/"
cd "$dest"
ar rcs native/librocksdb.a
ar rcs native/libjemalloc_pic.a
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR="$dest/target"
export ROCKSDB_LIB_DIR="$dest/native" JEMALLOC_OVERRIDE="$dest/native/libjemalloc_pic.a"
export RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all -C symbol-mangling-version=v0"
rustc +1.95.0 -vV
cargo +1.95.0 -V
cargo +1.95.0 rustc --manifest-path input/Cargo.toml --release --offline --locked -- \
    -Ccodegen-units=16 -Csave-temps -Clink-arg=-Wl,--emit-relocs
nm -SC target/release/receipt-open | grep -E ' [tT] <rocksdb::db::DBCommon.*>::open|drop_in_place::<std::io::error::Error>'
