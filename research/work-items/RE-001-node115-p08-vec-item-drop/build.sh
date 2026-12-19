#!/bin/bash
# Compile the probe; it is never run. Usage: build.sh OUTPUT_DIRECTORY. OUT/objects receives the objects after ThinLTO, for 1 and 16 codegen units.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
rm -rf "$out/objects"; mkdir -p "$out/objects"
for units in 1 16; do
    rm -rf "$out/b"; mkdir -p "$out/b"
    rustc +1.95.0 --edition=2021 --crate-type=bin --crate-name=app -C opt-level=3 -C overflow-checks=yes \
        -C codegen-units=$units -C lto=thin -C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all \
        --cap-lints allow -o "$out/b/app" "$packet/probe/main.rs"
    for object in "$out"/b/app.app.*rcgu.o; do
        cp "$object" "$out/objects/units$units.$(basename "$object")"
    done
done
rm -rf "$out/b"
