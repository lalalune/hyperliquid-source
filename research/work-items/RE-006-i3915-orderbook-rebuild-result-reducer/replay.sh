#!/usr/bin/env bash
set -euo pipefail
packet=research/work-items/RE-006-i3915-orderbook-rebuild-result-reducer
python3 "$packet/verify.py"
python3 "$packet/controls.py"
for profile in debug release; do
    flags=()
    if [ "$profile" = release ]; then flags+=(--release); fi
    cargo +1.95.0 test --offline --locked -j2 "${flags[@]}" --manifest-path src/node115-orderbook/Cargo.toml --test twap_result_reducer --test twap_spot_units --test twap_reference --test twap_take --test twap_drain
done
rustfmt +1.95.0 --edition 2024 --check src/node115-orderbook/src/twap_result_reducer.rs src/node115-orderbook/tests/twap_result_reducer.rs
git diff --check
