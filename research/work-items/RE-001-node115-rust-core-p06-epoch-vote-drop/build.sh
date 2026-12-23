#!/usr/bin/env bash
# Build this packet copy of the vendored-p05 JSON harness (default features, 16 codegen units) into OUT;
# the compared objects are in OUT/release/deps.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps" \
    cargo +1.95.0 build --release --offline --locked --manifest-path "$here/harness/Cargo.toml" --target-dir "$1"
