#!/bin/sh
# Build the harness into a new directory: sh build.sh OUT
set -eu
cd "$(dirname "$0")/harness"
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$1" cargo +1.95.0 build --release --locked --target x86_64-unknown-linux-gnu
