#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
export PYTHONDONTWRITEBYTECODE=1
export CARGO_BUILD_JOBS=2
packet=research/work-items/RE-008-i3926-consensus-rebuild-full-members
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 "$packet/replay.py"
python3 -O "$packet/replay.py"
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-execution-order/Cargo.toml
cargo +1.95.0 test --offline --locked -j2 --release --manifest-path src/node115-execution-order/Cargo.toml
cargo +1.95.0 clippy --offline --locked -j2 --all-targets --manifest-path src/node115-execution-order/Cargo.toml -- -D warnings
