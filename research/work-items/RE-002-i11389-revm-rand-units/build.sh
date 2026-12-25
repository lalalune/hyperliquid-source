#!/bin/sh
# Build the RE-002-i11389-revm-rand harness with N codegen units into a new directory: sh build.sh N OUT
set -eu
cd "$(dirname "$0")/../RE-002-i11389-revm-rand/harness"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS="$1" RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$2" cargo +1.95.0 build --release --locked --offline --target x86_64-unknown-linux-gnu
