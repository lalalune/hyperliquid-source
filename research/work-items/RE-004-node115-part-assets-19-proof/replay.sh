#!/bin/bash
set -euo pipefail
packet=research/work-items/RE-004-node115-part-assets-19-proof
harness=research/work-items/RE-004-node115-wire-qty-decimal-string/harness
args=(-j2 --target x86_64-unknown-linux-gnu --offline --locked)
rustc +1.95.0 -V
CARGO_TARGET_DIR="$PWD/work/test19" cargo +1.95.0 test "${args[@]}" \
    --manifest-path src/node115-quantity-preparation-adapter/Cargo.toml |
    grep '^test result:' | sed 's/; finished in .*//'
CARGO_TARGET_DIR="$PWD/work/a19" RUSTFLAGS='-C save-temps' \
    cargo +1.95.0 build "${args[@]}" --release --manifest-path "$harness/Cargo.toml"
python3 "$packet/verify.py"
