#!/usr/bin/env bash
set -euo pipefail
p="$(cd "$(dirname "$0")" && pwd)"
: "${OPENSSL_DIR:?extract the specified build headers and libraries first}"
: "${CARGO_TARGET_DIR:?choose a new, absolute target directory}"
export RUSTFLAGS=-Csave-temps OPENSSL_STATIC=0
cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$p/probe/Cargo.toml"
cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$p/control/Cargo.toml" --bin certprobe
