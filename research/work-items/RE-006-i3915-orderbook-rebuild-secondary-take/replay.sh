#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-006-i3915-orderbook-rebuild-secondary-take
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work/worker22
python3 -B "$p/verify.py" > work/worker22/secondary-replay.json
cmp "$p/static.json" work/worker22/secondary-replay.json
python3 -B "$p/controls.py" > work/worker22/secondary-controls.json
cmp "$p/controls.json" work/worker22/secondary-controls.json
export CARGO_BUILD_JOBS=2
cargo test --offline --locked --manifest-path src/node115-orderbook/Cargo.toml --test twap_secondary_take --test twap_result_reducer --test twap_take
cargo test --offline --locked --release --manifest-path src/node115-orderbook/Cargo.toml --test twap_secondary_take
rustfmt --edition 2024 --check src/node115-orderbook/src/twap_secondary_take.rs src/node115-orderbook/tests/twap_secondary_take.rs
git diff --check
