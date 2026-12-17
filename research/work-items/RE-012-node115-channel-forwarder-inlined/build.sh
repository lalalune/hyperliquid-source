#!/bin/bash
# Compile the probes; they are never run. Usage, from anywhere: build.sh OUTPUT_DIRECTORY
# OUT/worker has the worker, OUT/list tokio's push, OUT/pair the probe of the other two workers.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
cd "$packet/probe"
for layout in worker list; do
    rm -rf "$out/$layout"/target/release/deps/*{hl,node,base,net_utils}-*
    RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$out/$layout/target" cargo +1.95.0 build --release --offline --locked \
        $([ "$layout" = list ] && echo "--features hl/list")
done
"$packet/../RE-012-node115-channel-forwarder-workers/build.sh" "$out/pair"
