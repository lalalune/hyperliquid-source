#!/bin/sh
# build.sh OUT: clean build; keeps the post-ThinLTO objects in OUT/objects
set -e
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1"; out=$(cd "$1" && pwd)
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$out/target RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
cd "$here/harness"
cargo +1.95.0 build --release --offline ${LOCK---locked} -p bridge_events_bin
mkdir -p "$out/objects"; mv "$out/target/release/deps/"*.rcgu.o.rcgu.o "$out/objects/"; rm -rf "$out/target"
