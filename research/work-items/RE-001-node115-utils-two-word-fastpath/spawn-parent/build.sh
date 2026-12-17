#!/bin/bash
set -eu
for b in a b; do
  CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=work/audit-sv1-$b RUSTFLAGS="-C save-temps" \
    cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu \
      --manifest-path research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.toml
done
