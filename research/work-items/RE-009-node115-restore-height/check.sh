#!/usr/bin/env bash
set -euo pipefail
x=research/work-items/RE-009-node115-restore-height
t=${1:-$(mktemp -d "$PWD/work/restore-height.XXXXXXXX")}
export CARGO_TARGET_DIR="$t" RUSTFLAGS="-C save-temps"
cargo +1.95.0 build --release --offline --locked --manifest-path "$x/Cargo.toml"
"$t/release/restore-height" > "$t/heights.log"
python3 -B "$x/verify_restore.py" "$t"
