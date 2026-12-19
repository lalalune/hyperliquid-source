#!/usr/bin/env bash
# Build this packet's copy of the vendored-p05 JSON harness (serde_json 1.0.152) with feature second and 4 codegen units
# into DIR; the compared objects are in DIR/release/deps.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps" \
    cargo +1.95.0 build --release --offline --locked --features second --manifest-path "$here/harness/Cargo.toml" --target-dir "$1"
