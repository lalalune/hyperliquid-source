#!/bin/bash
# Compile the probe; it is never run. Usage: build.sh OUTPUT_DIRECTORY.
# probe/dep.rs is an upstream rlib (1 codegen unit); probe/main.rs is the final crate, linked with ThinLTO across
# both crates for 1 and 16 codegen units. OUT/objects receives the objects of both crates after ThinLTO; OUT/lib
# receives the standard library objects of the 1-unit link, used only to resolve data and callee relocations.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
flags=(--edition=2021 -C opt-level=3 -C overflow-checks=yes -C symbol-mangling-version=v0 --cap-lints allow)
rm -rf "$out/objects" "$out/lib"; mkdir -p "$out/objects" "$out/lib"
for units in 1 16; do
    rm -rf "$out/b"; mkdir -p "$out/b"
    rustc +1.95.0 "${flags[@]}" --crate-type=rlib --crate-name=dep -C codegen-units=1 -o "$out/b/libdep.rlib" "$packet/probe/dep.rs"
    rustc +1.95.0 "${flags[@]}" --crate-type=bin --crate-name=app -C codegen-units=$units -C lto=thin -C save-temps \
        -C link-arg=-Wl,--unresolved-symbols=ignore-all --extern dep="$out/b/libdep.rlib" -o "$out/b/app" "$packet/probe/main.rs"
    for object in "$out"/b/app.app.*rcgu.o "$out"/b/app.libdep.*.rcgu.o.rcgu.o; do
        cp "$object" "$out/objects/units$units.$(basename "$object")"
    done
    if [ "$units" = 1 ]; then
        for object in "$out"/b/app.*.rcgu.o.rcgu.o; do
            case "$(basename "$object")" in app.libdep.*) ;; *) cp "$object" "$out/lib/" ;; esac
        done
    fi
done
rm -rf "$out/b"
