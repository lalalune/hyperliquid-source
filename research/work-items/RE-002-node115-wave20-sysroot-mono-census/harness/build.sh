#!/bin/sh
# usage: build.sh <cgus> <target-root>   (offline, locked; rustc 1.95.0)
# Builds the harness with RUSTFLAGS='-C save-temps -C codegen-units=<cgus>' into
# <target-root>/cg<cgus>; census.py reads the post-ThinLTO .rcgu.o objects.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
CG=$1; ROOT=$2
export CARGO_TARGET_DIR="$ROOT/cg$CG"
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}
rm -f "$CARGO_TARGET_DIR"/x86_64-unknown-linux-gnu/release/deps/hl_w20_sm_*rcgu* 2>/dev/null || true
RUSTFLAGS="-C save-temps -C codegen-units=$CG" cargo +1.95.0 build --manifest-path "$HERE/Cargo.toml" \
  --release --target x86_64-unknown-linux-gnu --offline --locked
