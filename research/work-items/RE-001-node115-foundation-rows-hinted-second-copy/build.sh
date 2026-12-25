#!/bin/bash
# Compile the harness; it is never run. Usage, from the repository root: build.sh OUTPUT_DIRECTORY
set -euo pipefail
p=research/work-items/RE-001-node115-foundation-rows-hinted-second-copy
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
rustc +1.95.0 -V
cargo +1.95.0 -V
(cd "$p/harness" && CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out" \
  RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -Cllvm-args=-import-instr-limit=60" \
  cargo +1.95.0 build --release --offline --locked 2>&1 | grep -E "^error|Finished")
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify --rebuild "$out/release/deps"
