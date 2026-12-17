#!/usr/bin/env bash
set -euo pipefail
a=research/work-items/RE-009-node115-native-block-reads
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/native-reads.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
cargo +1.95.0 rustc --locked --offline --release --manifest-path "$a/Cargo.toml" \
    --bin native-block-reads -- -Ccodegen-units=8
scratch=$(mktemp -d "$CARGO_TARGET_DIR/fixture.XXXXXXXX")
"$CARGO_TARGET_DIR/release/native-block-reads" "$scratch/rpc"
python3 -B "$a/verify_reads.py" "$CARGO_TARGET_DIR"
