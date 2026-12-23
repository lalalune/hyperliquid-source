#!/bin/bash
# Compile the probe, which is never run. Usage, from anywhere: build.sh OUTPUT_DIRECTORY
# The number of codegen units decides which shared bodies stay out of line, so there are two builds.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
for units in 3 7; do
    rm -rf "$out/$units"/target/release/deps/*{hl,node,base,decode}-*
    (cd "$packet/probe" && RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$out/$units/target" cargo +1.95.0 build \
        --release --offline --locked --config "profile.release.package.node.codegen-units=$units")
done
