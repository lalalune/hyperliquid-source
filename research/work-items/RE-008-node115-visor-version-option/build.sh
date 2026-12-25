#!/bin/bash
# Compile the harness workspace; it is never run. Usage: build.sh OUTPUT_DIRECTORY.
# OUT/objects receives the alt_state_decode objects of the binary after ThinLTO; OUT/lib those of its other crates,
# used only to resolve data and callee relocations. Crates come from the offline cargo registry; nothing is downloaded.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/target"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
rm -rf "$out/objects" "$out/lib" "$out/target"; mkdir -p "$out/objects" "$out/lib"
(cd "$packet/harness" && cargo +1.95.0 build --release --offline --locked --quiet)
for object in "$out"/target/release/deps/alt_state_decode_bin-*.rcgu.o.rcgu.o; do
    case "$(basename "$object")" in
        *.alt_state_decode-*) cp "$object" "$out/objects/" ;;
        *) cp "$object" "$out/lib/" ;;
    esac
done
rm -rf "$out/target"
