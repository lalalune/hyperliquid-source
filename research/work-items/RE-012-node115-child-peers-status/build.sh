#!/bin/bash
# Compile the probe; it is never run. Usage, from anywhere: build.sh OUTPUT_DIRECTORY
# OUT/task has the task and its helpers, OUT/compare the map comparison.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
cd "$packet/probe"
for layout in task compare; do
    rm -rf "$out/$layout"/target/release/deps/*{hl,node,base}-*
    RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$out/$layout/target" cargo +1.95.0 build --release --offline --locked \
        $([ "$layout" = compare ] && echo "--features hl/compare")
done
