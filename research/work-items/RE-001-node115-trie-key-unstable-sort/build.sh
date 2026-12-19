#!/bin/sh
# Build the probe and copy the post-ThinLTO objects of the keysort library to $1.
set -eu
here=$(cd "$(dirname "$0")" && pwd); out=$1; t=$out/target
mkdir -p "$out/objects"
CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR=$t \
  cargo +1.95.0 build --release --offline --locked -j3 --manifest-path "$here/harness/Cargo.toml" > "$out/build.log" 2>&1
cp "$t"/release/deps/keysort-*.keysort-*.rcgu.o "$out/objects/"
ls "$out/objects" | wc -l
