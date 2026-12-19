#!/bin/bash
# Compile the probe; it is never run. Usage: build.sh OUTPUT_DIRECTORY.
# OUT/objects receives the probe crate's objects after ThinLTO, for 1 and 16 codegen units; OUT/lib receives the
# standard library objects of the 1-unit ThinLTO link, used only to resolve data and callee relocations.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
rm -rf "$out/objects" "$out/lib"; mkdir -p "$out/objects" "$out/lib"
for units in 1 16; do
    rm -rf "$out/b"; mkdir -p "$out/b"
    rustc +1.95.0 --edition=2021 --crate-type=bin --crate-name=app -C opt-level=3 -C overflow-checks=yes \
        -C codegen-units=$units -C lto=thin -C symbol-mangling-version=v0 -C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all \
        --cap-lints allow -o "$out/b/app" "$packet/probe/main.rs"
    for object in "$out"/b/app.app.*rcgu.o; do
        cp "$object" "$out/objects/units$units.$(basename "$object")"
    done
    if [ "$units" = 1 ]; then
        for object in "$out"/b/app.*.rcgu.o.rcgu.o; do cp "$object" "$out/lib/"; done
    fi
done
rm -rf "$out/b"
