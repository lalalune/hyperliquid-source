#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-archive-header-layout
t=${1:-$(mktemp -d "$PWD/work/archive-header.XXXXXXXX")}
export CARGO_TARGET_DIR="$t" RUSTFLAGS="-C save-temps"
export RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)"
for flag in '' --release; do
    cargo +1.95.0 test --offline --locked $flag --features archive-index,async-reader \
        --manifest-path src/node115-db/archive-block/Cargo.toml
done
bash research/work-items/RE-009-node115-archive-admission/check.sh "$t"
bash research/work-items/RE-009-node115-archive-task-ownership/check.sh "$t"
python3 -B "$p/verify_layout.py" "$t/release/block-join"
