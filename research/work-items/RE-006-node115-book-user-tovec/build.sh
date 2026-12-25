#!/bin/bash
# Compile the probe workspace; it is never run. Usage: build.sh OUTPUT_DIRECTORY.
# OUT/objects receives the probe binary's objects after ThinLTO; OUT/lib those of its dependencies, used only to
# resolve data and callee relocations. Sources come from the vendored crates in src/; nothing is downloaded.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/target"
root=$(realpath "$packet/../../..")
# panic locations name the node build path of the vendored serde_json (z_vendor/serde_json/src/ser.rs, 59 bytes)
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 --remap-path-prefix=$root/src/node-runtime/vendor/serde_json-1.0.154=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
rm -rf "$out/objects" "$out/lib" "$out/target"; mkdir -p "$out/objects" "$out/lib"
(cd "${PROBE:-$packet/probe}" && cargo +1.95.0 build --release --offline --locked --quiet -j 5)
for object in "$out"/target/release/deps/l1map_ser_bin-*.rcgu.o; do
    case "$(basename "$object")" in
        *thin-lto-after*) ;;
        *.l1map_ser_bin.*) cp "$object" "$out/objects/" ;;
        *) cp "$object" "$out/lib/" ;;
    esac
done
rm -rf "$out/target"
