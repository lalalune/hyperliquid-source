#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-core-open-helpers
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/core-open.XXXXXXXX")}
export RUSTFLAGS="-C save-temps" PATH="$PWD/$p:$PATH" RUSTC_WORKSPACE_WRAPPER=inline.sh
bin=$(realpath -m "$CARGO_TARGET_DIR/release/core-open")
dir=$(mktemp -d "${TMPDIR:-$CARGO_TARGET_DIR}/core.XXXXXXXX")
trap 'rm -rf "$dir"' EXIT
rustc +1.95.0 -Vv
cargo +1.95.0 -V
cargo +1.95.0 build --offline --locked --release --manifest-path "$p/Cargo.toml"
sha256sum < "$bin"
(cd "$dir" && HOME="$PWD" "$bin" "$PWD")
python3 -B "$p/verify_helpers.py" "$bin"
