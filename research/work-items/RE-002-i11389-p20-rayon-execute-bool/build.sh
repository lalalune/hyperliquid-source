#!/bin/sh
# Build the harness into a new directory: sh build.sh OUT (run from the repository root). Prints the deps directory.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
cd "$here/harness"
RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/t" cargo +1.95.0 build --release --locked --offline >&2
echo "$out/t/release/deps"
