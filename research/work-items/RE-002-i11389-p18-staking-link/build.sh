#!/bin/sh
# Build the harness into OUT (a new directory): sh build.sh OUT
# Every crate except tikv-jemalloc-sys (jem/) is a vendored tree of this repository; codegen-units = 16 as in RE-009 wave 9.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)
cd "$here/harness"
RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out" \
    cargo +1.95.0 build --release --offline --locked
