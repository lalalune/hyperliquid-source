#!/bin/bash
# Compile the probe in two codegen-unit layouts; nothing is run. Usage: build.sh OUTPUT_DIRECTORY
#   "third":  6 units with all companion users give drift::sort and the quicksort
#   "second": 6 units without the third unstable sort give the quicksort, the pivot helper and the small sort
# The layout is passed in RUSTFLAGS, so both layouts keep the same crate hash and symbol names.
set -euo pipefail
packet=$(realpath "$(dirname "$0")"); out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
rm -rf "$out/objects" "$out/libs"; mkdir -p "$out/objects" "$out/libs"; cd "$packet/probe"
for layout in third second; do
    rm -rf "$out/target"
    CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/target" \
        RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true --check-cfg cfg(companions,third,second) -C codegen-units=6 --cfg companions --cfg $layout" \
        cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu
    for object in "$out"/target/x86_64-unknown-linux-gnu/release/deps/vset_pair_bin*.rcgu.o; do
        name=$layout.$(basename "$object")
        case $name in *.vset_pair_probe-*) cp "$object" "$out/objects/$name" ;; *) cp "$object" "$out/libs/$name" ;; esac
    done
done
rm -rf "$out/target"
