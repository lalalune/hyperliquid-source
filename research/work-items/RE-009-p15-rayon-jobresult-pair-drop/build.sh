#!/bin/sh
# Build the harness into a new directory: sh build.sh OUT
set -eu
cd "$(dirname "$0")/rayon"
CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$1" cargo +1.95.0 build --release --locked --offline
