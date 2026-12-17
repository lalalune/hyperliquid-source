#!/usr/bin/env bash
set -euo pipefail
packet=research/work-items/RE-008-i3926-consensus-rebuild-signer-lookup
mkdir -p work/worker10-signer-lookup
python3 -B "$packet/check.py" > work/worker10-signer-lookup/observations.json
diff -u "$packet/observations.json" work/worker10-signer-lookup/observations.json
export CARGO_BUILD_JOBS=2
cargo test --locked --offline --manifest-path src/node115-execution-order/Cargo.toml
cargo test --locked --offline --release --manifest-path src/node115-execution-order/Cargo.toml
cargo clippy --locked --offline --manifest-path src/node115-execution-order/Cargo.toml --all-targets -- -D warnings
