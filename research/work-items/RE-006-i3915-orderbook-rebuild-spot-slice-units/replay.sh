#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
export CARGO_BUILD_JOBS=2
python3 research/work-items/RE-006-i3915-orderbook-rebuild-spot-slice-units/verify.py
for profile in debug release; do
    flags=()
    if [ "$profile" = release ]; then flags=(--release); fi
    cargo +1.95.0 test --offline --locked "${flags[@]}" --manifest-path src/node115-twap-quantity/Cargo.toml
    cargo +1.95.0 test --offline --locked "${flags[@]}" --manifest-path src/node115-orderbook/Cargo.toml \
        --test twap_spot_quantity --test twap_spot_units --test twap_reference --test twap_drain --test twap_take
done
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path src/node115-twap-quantity/Cargo.toml -- -D warnings
rustfmt +1.95.0 --edition 2024 --check src/node115-orderbook/src/twap_spot_quantity.rs \
    src/node115-orderbook/tests/twap_spot_quantity.rs src/node115-orderbook/tests/twap_spot_units.rs
git diff --check
