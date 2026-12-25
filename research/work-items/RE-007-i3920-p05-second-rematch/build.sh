#!/usr/bin/env bash
# Build the vendored-p05 JSON harness with feature second and v0 symbol names into DIR; objects are in DIR/release/deps.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build --release --offline --locked --features second --manifest-path "$here/../RE-001-node115-vendored-p05-json-access/harness/Cargo.toml" --target-dir "$1"
