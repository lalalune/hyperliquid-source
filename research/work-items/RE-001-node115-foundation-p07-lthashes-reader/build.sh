#!/usr/bin/env bash
# Build the workspace (RE-012 IP config reader workspace plus reload::load_lt) into DIR; compared objects are in DIR/release/deps.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps" \
    cargo +1.95.0 build --release --offline --locked --manifest-path "$here/workspace/Cargo.toml" --target-dir "$1"
