#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-stored-archive-errors
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/stored115.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
bash research/work-items/RE-009-node115-pinned-block-value/check.sh "$CARGO_TARGET_DIR"
cargo +1.95.0 fmt --manifest-path "$p/Cargo.toml" --check
cargo +1.95.0 build --offline --locked --release --manifest-path "$p/Cargo.toml"
"$CARGO_TARGET_DIR/release/archive-errors"
python3 -B "$p/verify_stored.py" "$CARGO_TARGET_DIR"
