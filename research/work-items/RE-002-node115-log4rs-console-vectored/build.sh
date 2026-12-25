#!/bin/bash
# ThinLTO build at 16 codegen units. Crates come from crates.io (or a warm cache) as pinned in Cargo.lock.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/log4rs-console-vectored}")
rustc +1.95.0 -Vv
rm -rf "$out/cgu16"
CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
    CARGO_TARGET_DIR=$out/cgu16 cargo +1.95.0 build --release --locked --manifest-path "$p/Cargo.toml"
# Second build: the node's recovered versions of log4rs's dependencies (versions.tsv) plus the file_appender feature.
# It moves drop_in_place<Vec<Vec<Piece>>> out of drop_in_place<Piece> and gives the 474-byte Vec<Vec<Piece>>::drop.
rm -rf "$out/pinned"
CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
    CARGO_TARGET_DIR=$out/pinned cargo +1.95.0 build --release --locked --manifest-path "$p/pinned/Cargo.toml"
