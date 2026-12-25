#!/usr/bin/env bash
# Usage, from the repository root: build.sh OUTPUT_DIRECTORY. Compiles, never runs.
set -euo pipefail
p=research/work-items/RE-012-node115-rate-charge
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out" cargo +1.95.0 rustc --release --offline --locked --manifest-path "$p/Cargo.toml" \
    --bin rate-charge -- -Clink-arg=-Wl,--emit-relocs
python3 -B "$p/compare.py" "$out/release/rate-charge"
