#!/bin/bash
set -euo pipefail
out=${1:?fresh directory}
test ! -e "$out"
mkdir -p "$out"
p=research/work-items/RE-007-node115-dex-registry-identity-batch-12
RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 rustc --release --offline --locked -j4 \
    --bin alt_state_decode_bin --manifest-path "$p/harness/b/Cargo.toml" \
    --target-dir "$out/schema/x86_64-unknown-linux-gnu" -- -Cllvm-args=-import-instr-limit=75 -Clinker=true \
    >"$out/schema.log" 2>&1
