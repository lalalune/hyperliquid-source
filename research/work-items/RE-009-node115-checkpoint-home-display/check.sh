#!/usr/bin/env bash
set -euo pipefail
a=research/work-items/RE-009-node115-checkpoint-home-display
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/display115.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
p=src/node115-db
cargo +1.95.0 fmt --check --manifest-path "$a/Cargo.toml"
rustfmt +1.95.0 --edition 2024 --check "$p/src/db_home/checkpoint.rs" "$p/tests/checkpoint_home.rs"
for flag in "" --release; do
    cargo +1.95.0 test --locked --offline $flag --manifest-path "$p/Cargo.toml" --test checkpoint_home
done
cargo +1.95.0 build --locked --offline --release --manifest-path "$a/Cargo.toml"
"$CARGO_TARGET_DIR/release/checkpoint-display"
python3 -B "$a/verify_display.py" "$CARGO_TARGET_DIR"
