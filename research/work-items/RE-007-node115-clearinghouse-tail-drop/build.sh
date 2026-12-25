#!/bin/bash
# Compile the probe with 4 and with 16 codegen units; it is never run. Usage: build.sh OUTPUT_DIRECTORY.
# OUT/objects receives the probe crate's objects after ThinLTO; OUT/lib the dependency and standard library objects
# of the 4-unit link, used only to resolve data and callee relocations. Needs the locked crates in the cargo cache.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
export CARGO_INCREMENTAL=0
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
rm -rf "$out/objects" "$out/lib" "$out/src"; mkdir -p "$out/objects" "$out/lib"
cp -r "$packet/probe" "$out/src"
for units in 4 16; do
    export CARGO_TARGET_DIR="$out/target-$units"
    rm -rf "$CARGO_TARGET_DIR"
    (cd "$out/src" && cargo +1.95.0 build --release --offline --locked --quiet -j 5 \
        --config "profile.release.codegen-units=$units")
    for object in "$CARGO_TARGET_DIR"/release/deps/statedrop-*.rcgu.o; do
        case "$(basename "$object")" in
            *.statedrop.*) cp "$object" "$out/objects/u$units-$(basename "$object")" ;;
            *) [ "$units" = 16 ] || cp "$object" "$out/lib/" ;;
        esac
    done
    rm -rf "$CARGO_TARGET_DIR"
done
rm -rf "$out/src"
