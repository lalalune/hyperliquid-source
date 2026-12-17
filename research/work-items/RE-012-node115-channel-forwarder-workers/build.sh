#!/bin/bash
# Compile the probe twice; it is never run. Usage, from anywhere: build.sh OUTPUT_DIRECTORY
# OUT/workers has the two workers, OUT/send has the two `send` functions.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
cd "$packet/probe"
for layout in workers send; do
    rm -rf "$out/$layout"/target/release/deps/*{hl,node,base,net_utils}-*
    RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$out/$layout/target" cargo +1.95.0 build --release --offline --locked \
        $([ "$layout" = workers ] && echo "--features hl/workers")
done
