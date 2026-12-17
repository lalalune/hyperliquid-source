#!/usr/bin/env bash
# Build the harness into DIR; the compared objects are in DIR/release/deps.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked --manifest-path "$here/harness/Cargo.toml" --target-dir "$1"
