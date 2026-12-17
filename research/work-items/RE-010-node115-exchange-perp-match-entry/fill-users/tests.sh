#!/usr/bin/env bash
set -euo pipefail
echo 'RE-010 #3919 exchange fill users'
sha256sum artifacts/node/115/hl-node src/exchange/Cargo.lock
rustc --version
cargo --version
echo 'cargo test --locked --offline --manifest-path src/exchange/Cargo.toml --lib perp_fill_size:: -- --test-threads=1'
cargo test --locked --offline --manifest-path src/exchange/Cargo.toml --lib perp_fill_size:: -- --test-threads=1
echo 'Cargo exit 0'
