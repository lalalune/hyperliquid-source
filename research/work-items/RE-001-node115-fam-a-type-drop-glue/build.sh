#!/bin/sh
# Build the harness and copy its post-ThinLTO objects to $1. The link step fails by design: the allocator functions
# (_rjem_*) are only declared. The compiler has written all objects by then.
set -u
here=$(cd "$(dirname "$0")" && pwd); root=$(cd "$here/../../.." && pwd); out=$1; t=$out/target
mkdir -p "$out"
vendor=$root/src/node115-risk-spot-hold-reserve/vendor
RUSTFLAGS="-C save-temps --remap-path-prefix=$vendor=/home/ubuntu/hl/code_Mainnet/z_vendor" CARGO_TARGET_DIR=$t \
  cargo +1.95.0 build --release --offline --locked --manifest-path "$here/harness/Cargo.toml" > "$out/build.log" 2>&1
mkdir -p "$out/objects"
cp "$t"/release/deps/state_drop_bin-*.rcgu.o "$out/objects/"
ls "$out/objects" | wc -l
