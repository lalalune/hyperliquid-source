#!/bin/bash
# Compile the probe with 2 and 3 codegen units, and with 2 units and feature harness; nothing is run. Usage: build.sh OUTPUT_DIRECTORY
set -euo pipefail
packet=$(realpath "$(dirname "$0")"); out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
rm -rf "$out/objects" "$out/libs"; mkdir -p "$out/objects" "$out/libs"; cd "$packet/probe"
for layout in "2" "3" "2 --features harness"; do
    set -- $layout; units=$1; shift; tag=${2:+-$2}
    rm -rf "$out/target"
    RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_TARGET_DIR="$out/target" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$units \
        cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu "$@"
    for object in "$out"/target/x86_64-unknown-linux-gnu/release/deps/p07_bin*.rcgu.o; do
        name=units$units$tag.$(basename "$object")
        case $name in *.p07_probe-*) cp "$object" "$out/objects/$name" ;; *) cp "$object" "$out/libs/$name" ;; esac
    done
done
rm -rf "$out/target"
