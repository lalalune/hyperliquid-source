#!/usr/bin/env bash
# Build the trading-state encoders harness with UNITS codegen units into DIR; the compared objects are in DIR/x86_64-unknown-linux-gnu/release/deps.
# usage: build.sh DIR UNITS   (this packet uses UNITS 3)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${2:?usage: build.sh DIR UNITS} RUSTFLAGS="${EXTRA_RUSTFLAGS:-} -C save-temps" cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path "$here/../RE-002-node115-trading-state-encoders/harness/Cargo.toml" --target-dir "$1"
