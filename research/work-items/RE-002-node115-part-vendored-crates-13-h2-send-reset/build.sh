#!/bin/bash
set -euo pipefail
# Compile the packet harness (axum 0.6.20 server over hyper 0.14.29 and h2 0.3.26) into a new directory. No execution.
p=research/work-items/RE-002-node115-part-vendored-crates-13-h2-send-reset
t="$(realpath -m "${1:?usage: build.sh NEW_DIRECTORY}")"
mkdir "$t"
cp -r "$p/harness/." "$t/h"
CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked \
  --manifest-path "$t/h/Cargo.toml" --target-dir "$t/target" \
  --config profile.release.package.hl_ax_probe.codegen-units=2
for o in "$t"/target/release/deps/hl_ax_probe-*.rcgu.o; do nm -S --defined-only "$o" | grep 'DynStreams.*send_reset17' || true; done
