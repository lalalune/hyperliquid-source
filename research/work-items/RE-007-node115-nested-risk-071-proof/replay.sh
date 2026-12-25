#!/bin/bash
# SPDX-License-Identifier: MIT
set -eu
p=research/work-items/RE-007-node115-nested-risk-071-proof
d=research/work-items/RE-007-node115-asset-notional-folds
mkdir -p work
rustc +1.95.0 -Vv
RUSTFLAGS='-C save-temps' cargo +1.95.0 build -j2 --release --offline --locked \
    --manifest-path "$d/harness/Cargo.toml" --target-dir work/r071 >work/build071 2>&1
python3 "$p/verify.py"
