#!/usr/bin/env bash
# Build the RE-002-node115-part-vendored-crates-13-hyper-conn-map harness unchanged (hyper 0.14.29 client over hyper-tls,
# futures-util 0.3.31, tokio 1.53.1, rustc 1.95.0 ThinLTO, driver codegen-units 16). Usage: build.sh OUT_DIR (empty; run from
# the repository root; cargo fetch needs crates.io). Objects land in OUT_DIR/cgu16/p13app-*.rcgu.o.
set -euo pipefail
rustc +1.95.0 -V
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-hyper-conn-map/census.py --build "$1"
