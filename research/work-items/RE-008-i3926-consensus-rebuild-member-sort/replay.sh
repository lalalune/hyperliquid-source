#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
export PYTHONDONTWRITEBYTECODE=1
export CARGO_BUILD_JOBS=2
python3 research/work-items/RE-008-i3926-consensus-rebuild-member-sort/replay.py
python3 -O research/work-items/RE-008-i3926-consensus-rebuild-member-sort/replay.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-execution-order/Cargo.toml
cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-execution-order/Cargo.toml
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path src/node115-execution-order/Cargo.toml -- -D warnings
mkdir -p work/worker10-member-sort
rustc +1.95.0 --edition=2021 --test research/work-items/RE-008-i3926-consensus-rebuild-member-sort/contract.rs -o work/worker10-member-sort/contract-debug
work/worker10-member-sort/contract-debug
rustc +1.95.0 --edition=2021 -C opt-level=3 -C overflow-checks=yes --test research/work-items/RE-008-i3926-consensus-rebuild-member-sort/contract.rs -o work/worker10-member-sort/contract-release
work/worker10-member-sort/contract-release
