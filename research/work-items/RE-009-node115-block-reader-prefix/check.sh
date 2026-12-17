#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-block-reader-prefix
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/reader-prefix.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
cargo +1.95.0 rustc --release --locked --offline --manifest-path "$p/Cargo.toml" \
    --bin block-reader-prefix -- -Copt-level=2
"$CARGO_TARGET_DIR/release/block-reader-prefix"
python3 -B "$p/verify_prefix.py" "$CARGO_TARGET_DIR"
