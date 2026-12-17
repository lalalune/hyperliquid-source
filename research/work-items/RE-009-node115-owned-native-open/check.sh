#!/usr/bin/env bash
set -euo pipefail
a=research/work-items/RE-009-node115-owned-native-open
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/owned-open.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
cargo +1.95.0 build --locked --offline --release --manifest-path "$a/Cargo.toml"
scratch=$(mktemp -d "$CARGO_TARGET_DIR/owner.XXXXXXXX")
"$CARGO_TARGET_DIR/release/owned-native" "$scratch/db"
python3 -B "$a/verify_open.py" "$CARGO_TARGET_DIR"
