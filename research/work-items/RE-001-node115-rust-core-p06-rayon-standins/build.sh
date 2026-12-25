#!/usr/bin/env bash
# Build harness/ (rayon 1.10.0, rayon-core 1.12.1, vendored jemalloc; 16 codegen units, thin LTO) into OUT;
# the compared objects are OUT/release/deps/rj-*.rcgu.o. Needs the crates in the local cargo cache (offline).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
RUSTFLAGS="-C save-temps -C codegen-units=16" CARGO_INCREMENTAL=0 \
    cargo +1.95.0 build --release --offline --locked --manifest-path "$here/harness/Cargo.toml" --target-dir "$1"
