#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-archive-join-error
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/join-error.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
cargo +1.95.0 fmt --manifest-path "$p/Cargo.toml" --check
cargo +1.95.0 rustc --release --locked --offline --manifest-path "$p/Cargo.toml" \
    --bin task-failure -- -Ccodegen-units=8 -Cllvm-args=-inline-cold-callsite-threshold=100
binary="$CARGO_TARGET_DIR/release/task-failure"
sha256sum "$binary"
timeout 40 "$binary"
python3 -B "$p/verify_error.py" "$binary"
