#!/bin/bash
# build.sh OUT: build the probe and keep its objects in OUT/probe. Nothing is run.
set -eu
out=$1
here=$(dirname "$0")
export CARGO_TARGET_DIR=$PWD/$out/target CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps"
cargo +1.95.0 build -q --manifest-path "$here/probe/Cargo.toml" --locked --offline --release -j4
mkdir -p "$out/probe"
find "$CARGO_TARGET_DIR/release/deps" -name 'row_scans-*.rcgu.o' -exec mv -t "$out/probe" {} +
rm -rf "$CARGO_TARGET_DIR"
