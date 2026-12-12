#!/bin/sh
set -eu
p="$(cd "$(dirname "$0")" && pwd)"
: "${CARGO_TARGET_DIR:?choose a clean absolute directory}"
export RUSTFLAGS=-Csave-temps
cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$p/probe/Cargo.toml"
