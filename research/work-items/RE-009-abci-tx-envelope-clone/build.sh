#!/usr/bin/env bash
# build.sh OUT: compile the probe with Rust 1.95.0; nothing is executed. Post-ThinLTO objects end up in OUT/release/deps.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1"; out=$(cd "$1" && pwd)
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$out
cargo +1.95.0 rustc --release --offline --locked --manifest-path "$here/Cargo.toml" -- -Csave-temps
