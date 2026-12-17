#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-checkpoint-publication
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/writer115.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
cargo +1.95.0 fmt --manifest-path "$p/Cargo.toml" --check
cargo +1.95.0 rustc --offline --locked --release --manifest-path "$p/Cargo.toml" --bin publish-checkpoint -- -Ccodegen-units=16
sha256sum "$CARGO_TARGET_DIR/release/publish-checkpoint"
probe=$(realpath "$CARGO_TARGET_DIR/release/publish-checkpoint")
(cd "$(mktemp -d "$CARGO_TARGET_DIR/publish.XXXXXXXX")" && "$probe" "root 1")
python3 -B "$p/verify_publication.py" "$CARGO_TARGET_DIR/release"
