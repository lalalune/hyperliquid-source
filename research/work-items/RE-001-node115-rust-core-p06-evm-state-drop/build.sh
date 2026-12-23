#!/usr/bin/env bash
# Build harness/ (bytes 1.11.1, serde 1.0.229, serde_json 1.0.154, vendored jemalloc from src/*/vendor; 16 codegen units, thin LTO) into OUT;
# the compared objects are OUT/release/deps/esprobe-*.rcgu.o. All crates come from path patches in harness/Cargo.toml (offline).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
RUSTFLAGS="-C save-temps -C codegen-units=16" CARGO_INCREMENTAL=0 \
    cargo +1.95.0 build --release --offline --locked --manifest-path "$here/harness/Cargo.toml" --target-dir "$1"
