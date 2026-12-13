#!/usr/bin/env bash
set -euo pipefail
w=research/work-items/RE-009-node115-block-table-keys
t=${1:-$(mktemp -d "$PWD/work/block-table.XXXXXXXX")}
export CARGO_TARGET_DIR="$t" RUSTFLAGS="-C save-temps"
cargo +1.95.0 build --offline --locked --release --manifest-path "$w/Cargo.toml"
"$t/release/block-table-keys" > "$t/keys.log"
python3 -B "$w/verify_keys.py" "$t"
