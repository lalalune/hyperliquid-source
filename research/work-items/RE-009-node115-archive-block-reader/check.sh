#!/usr/bin/env bash
set -euo pipefail
a=research/work-items/RE-009-node115-archive-block-reader
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/archive-reader.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
for flag in '' --release; do
    cargo +1.95.0 test --offline --locked $flag --manifest-path src/node115-db/archive-block/Cargo.toml
done
cargo +1.95.0 build --offline --release --locked --manifest-path "$a/Cargo.toml"
"$CARGO_TARGET_DIR/release/archive-block-reader"
python3 -B "$a/verify_archive.py" "$CARGO_TARGET_DIR"
