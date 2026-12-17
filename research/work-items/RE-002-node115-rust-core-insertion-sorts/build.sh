#!/bin/bash
# Compile the probe; it is never run. Usage: build.sh OUTPUT_DIRECTORY
# OUT/objects receives the probe objects after ThinLTO, for 1 and for 16 codegen units.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
rm -rf "$out/objects"; mkdir -p "$out/objects"
cd "$packet/probe"
for units in 1 16; do
    rm -rf "$out/target"
    RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$out/target" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$units \
        cargo +1.95.0 build --release --offline --locked
    for object in "$out"/target/release/deps/app*.app.*rcgu.o; do
        cp "$object" "$out/objects/units$units.$(basename "$object")"
    done
done
rm -rf "$out/target"
