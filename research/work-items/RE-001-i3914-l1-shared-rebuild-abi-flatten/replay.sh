#!/usr/bin/env bash
set -euo pipefail
packet=research/work-items/RE-001-i3914-l1-shared-rebuild-abi-flatten
export CARGO_BUILD_JOBS=2
export PYTHONDONTWRITEBYTECODE=1
export CARGO_TARGET_DIR="${EVENT_FLATTEN_TARGET_DIR:-$PWD/work/worker40-event-flatten-replay}"
export RUSTFLAGS='-C save-temps'
cargo +1.95.0 build --offline --locked --release --manifest-path "$packet/harness/Cargo.toml"
python3 "$packet/check.py" --objects "$CARGO_TARGET_DIR"
cargo +1.95.0 test --offline --locked --release --manifest-path "$packet/harness/Cargo.toml"
