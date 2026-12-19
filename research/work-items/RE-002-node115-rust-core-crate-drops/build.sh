#!/bin/bash
# Compile the locked Cargo probe; it is never run. Usage: build.sh OUTPUT_DIRECTORY.
# OUT/objects receives the compiler objects saved after ThinLTO (-C save-temps)
# and the dependency rlibs, which resolve callees.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
rm -rf "$out/objects" "$out/t"; mkdir -p "$out/objects"
CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked \
    --manifest-path "$packet/probe/Cargo.toml" --target-dir "$out/t"
for object in "$out"/t/release/deps/*.rcgu.o; do
    cp "$object" "$out/objects/"
done
cp "$out"/t/release/deps/*.rlib "$out/objects/"
