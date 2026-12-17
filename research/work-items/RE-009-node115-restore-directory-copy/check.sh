#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-restore-directory-copy
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/words115.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
cargo +1.95.0 fmt --manifest-path "$p/Cargo.toml" --check
args=(--locked --offline --release --manifest-path "$p/Cargo.toml" --bin restore-words)
cargo +1.95.0 test "${args[@]}"
cargo +1.95.0 rustc "${args[@]}" -- -Ccodegen-units=8
sha256sum "$CARGO_TARGET_DIR/release/restore-words"
python3 -B "$p/verify_copy.py" "$CARGO_TARGET_DIR/release"
