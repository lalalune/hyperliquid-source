#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-pending-tree-release
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/tree115.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
cargo +1.95.0 fmt --manifest-path "$p/Cargo.toml" --check
cargo +1.95.0 build --offline --locked --release --manifest-path "$p/Cargo.toml"
"$CARGO_TARGET_DIR/release/pending-tree-release"
python3 -B "$p/verify_release.py" "$CARGO_TARGET_DIR"
