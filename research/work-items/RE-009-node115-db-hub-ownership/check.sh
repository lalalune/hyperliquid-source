#!/usr/bin/env bash
# Run only this locally built fixture, with a fresh synthetic home on every run.
set -euo pipefail
r=research/work-items/RE-009-node115-db-hub-ownership
t=${1:-$(mktemp -d "$PWD/work/hub.XXXXXXXX")}
export CARGO_TARGET_DIR="$t" RUSTFLAGS="-C save-temps"
cargo +1.95.0 build --locked --release --offline --manifest-path "$r/Cargo.toml"
d=$(mktemp -d "$t/home.XXXXXXXX")
sha256sum "$t/release/hub-ownership"
HOME="$d" "$t/release/hub-ownership" "$d"
python3 -B "$r/verify_hub.py" "$t/release/deps"
