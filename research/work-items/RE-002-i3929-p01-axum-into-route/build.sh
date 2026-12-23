#!/usr/bin/env bash
# Build the axum 0.8.4 route probe. Usage: build.sh OUT_DIR (run from the repository root; prints the deps directory).
set -euo pipefail
here=research/work-items/RE-002-i3929-p01-axum-into-route
out=$(mkdir -p "$1" && cd "$1" && pwd)
rustc +1.95.0 -V >&2
CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR=$out cargo +1.95.0 build --locked --release --manifest-path "$here/Cargo.toml" >&2
echo "$out/release/deps"
