#!/bin/bash
# Compile the crate; it is never run. Usage: build.sh OUTPUT_DIRECTORY.
# OUT/objects receives the objects of this crate after ThinLTO (16 codegen units, release profile of Cargo.toml);
# OUT/lib receives the other archive members (standard library and dependencies), used only to resolve relocations.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
rm -rf "$out"; mkdir -p "$out/objects" "$out/lib" "$out/ar"
CARGO_HOME="$out/home" CARGO_TARGET_DIR="$out/t" cargo +1.95.0 build --release --offline --locked \
    --manifest-path "$packet/Cargo.toml" 2>&1 | tail -1
(cd "$out/ar" && ar x "$out/t/release/libnode115_p06_multisig_hash_bytes.a")
for o in "$out"/ar/*.o; do
    case "$(basename "$o")" in
        node115_p06_multisig_hash_bytes-*) cp "$o" "$out/objects/" ;;
        *) cp "$o" "$out/lib/" ;;
    esac
done
ls "$out/objects" | wc -l
