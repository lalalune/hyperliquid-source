#!/usr/bin/env bash
# Build probe/ (book UntriggeredOrder model crate rec with 16 codegen units; ThinLTO, overflow checks, jemalloc) into OUT.
# The compared objects are OUT/release/deps/hl-*.rec-*.rcgu.o.rcgu.o. All crates come from path patches (offline).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 \
    cargo +1.95.0 build --release --offline --locked --manifest-path "$here/probe/Cargo.toml" --target-dir "$1"
