#!/usr/bin/env bash
set -euo pipefail
packet=research/work-items/RE-008-i3926-consensus-rebuild-map-projection
mkdir -p work/worker10-map-projection
python3 -B "$packet/check.py" > work/worker10-map-projection/observations.json
diff -u "$packet/observations.json" work/worker10-map-projection/observations.json
python3 -B research/work-items/RE-008-node115-execution-order/verify.py
export CARGO_BUILD_JOBS=2
cargo test --locked --offline --manifest-path src/node115-execution-order/Cargo.toml
cargo test --locked --offline --release --manifest-path src/node115-execution-order/Cargo.toml
cargo clippy --locked --offline --manifest-path src/node115-execution-order/Cargo.toml --all-targets -- -D warnings
