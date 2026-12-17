#!/usr/bin/env bash
set -euo pipefail
p="$(cd "$(dirname "$0")" && pwd)"
: "${CARGO_TARGET_DIR:?choose an absolute target directory}"
export RUSTFLAGS=-Csave-temps
cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$p/probe/Cargo.toml"
cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$p/earlier/Cargo.toml"
