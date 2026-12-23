#!/usr/bin/env bash
# Build this packet copy of the vendored-p05 JSON harness (TWAP heap as BinaryHeap of Reverse) with feature second into DIR; the compared objects are in DIR/release/deps.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked --features second --manifest-path "$here/harness/Cargo.toml" --target-dir "$1"
