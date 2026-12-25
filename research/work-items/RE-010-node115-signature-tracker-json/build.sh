#!/usr/bin/env bash
# Build the driver twice into DIR: DIR/one is the first reader copy, DIR/second the second one (feature `second`).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_INCREMENTAL=0
cargo +1.95.0 build --release --offline --locked --manifest-path "$here/harness/Cargo.toml" --target-dir "$1/one"
cargo +1.95.0 build --release --offline --locked --manifest-path "$here/harness/Cargo.toml" --target-dir "$1/second" --features second
