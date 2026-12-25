#!/bin/bash
# Compile the probe; it is never run. Usage: build.sh OUTPUT_DIRECTORY. OUT/objects receives the probe objects after ThinLTO, for 4 and 16 codegen units; OUT/lib the standard library objects of the 4-unit build, used only to resolve callee relocations.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
rm -rf "$out/objects" "$out/lib"; mkdir -p "$out/objects" "$out/lib"
for units in 4 16; do
    rm -rf "$out/b"; mkdir -p "$out/b"
    rustc +1.95.0 --edition=2024 -Copt-level=3 -Crelocation-model=pic --out-dir "$out/b" -Csave-temps \
        -Ccodegen-units=$units -Coverflow-checks=off -Clto=thin -C link-arg=-Wl,--unresolved-symbols=ignore-all \
        "$packet/probe/probe.rs"
    for object in "$out"/b/probe.probe.*rcgu.o; do
        case "$object" in *thin-lto*|*no-opt*) ;; *) cp "$object" "$out/objects/units$units.$(basename "$object")" ;; esac
    done
    if [ $units = 4 ]; then
        for object in "$out"/b/probe.*.rcgu.o.rcgu.o; do cp "$object" "$out/lib/"; done
    fi
done
rm -rf "$out/b"
