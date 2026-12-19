#!/bin/bash
# Compile the probe (3 codegen units, ThinLTO, rustc 1.95.0) and copy its objects (probe crate to objects/, the rest to libs/); nothing is run.
# Usage: build.sh OUTPUT_DIRECTORY
set -euo pipefail
packet=$(realpath "$(dirname "$0")"); out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
rm -rf "$out/objects" "$out/libs" "$out/target"; mkdir -p "$out/objects" "$out/libs"; cd "$packet/probe"
CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_TARGET_DIR="$out/target" \
    cargo +1.95.0 build --release --offline --locked
for object in "$out"/target/release/deps/p07_l1map616-*.rcgu.o; do
    case $(basename "$object") in *.p07_l1map616-*) cp "$object" "$out/objects/" ;; *) cp "$object" "$out/libs/" ;; esac
done
rm -rf "$out/target"
