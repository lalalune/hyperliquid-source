#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-evm-hub
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/evm-hub.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
dir=$(mktemp -d "${TMPDIR:-$CARGO_TARGET_DIR}/evm.XXXXXXXX")
trap 'rm -rf "$dir"' EXIT
rustc +1.95.0 -Vv
cargo +1.95.0 -V
cargo +1.95.0 build --offline --locked --release --manifest-path "$p/Cargo.toml"
for profile in direct evm-hub; do
    bin=$(realpath "$CARGO_TARGET_DIR/release/$profile")
    echo "$profile"
    sha256sum < "$bin"
    mkdir "$dir/$profile"
    (cd "$dir/$profile" && HOME="$PWD" "$bin" "$PWD")
done
python3 -B "$p/verify_hub.py" "$CARGO_TARGET_DIR/release/evm-hub"
