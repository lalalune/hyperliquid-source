#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-checkpoint-scan-errors
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/scan.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
cargo +1.95.0 build --offline --locked --release --manifest-path "$p/Cargo.toml"
f="$CARGO_TARGET_DIR/release/checkpoint-scan"
sha256sum "$f"
"$f" "$(mktemp -d "$CARGO_TARGET_DIR/home.XXXXXXXX")"
python3 -B "$p/verify_scan.py" "$CARGO_TARGET_DIR/release/deps"
python3 -B "$p/verify_limit.py"
