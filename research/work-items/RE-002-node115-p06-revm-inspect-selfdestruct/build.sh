#!/bin/sh
# Build the unchanged harness of RE-002-i11389-revm-inspect-log into a new directory: sh build.sh OUT
set -eu
mkdir -p "$1"
out=$(cd "$1" && pwd)
cd "$(dirname "$0")/../RE-002-i11389-revm-inspect-log/harness"
RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out" cargo +1.95.0 build --release --locked --offline --target x86_64-unknown-linux-gnu
