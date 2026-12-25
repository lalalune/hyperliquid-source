#!/usr/bin/env bash
# Usage: build.sh OUTPUT_DIRECTORY [CODEGEN_UNITS [FEATURES]]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
export RUSTFLAGS="-C save-temps -Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${2:-16}
rm -rf "${out:?}/build" "${out:?}/objects"
cargo +1.95.0 build --release --offline --locked --quiet --manifest-path "$here/Cargo.toml" --target-dir "$out/build" ${3:+--features "$3"}
mkdir "$out/objects"
for object in "$out/build"/release/deps/checkpoint_retries-*.rcgu.o; do
    if [[ $object != *no-opt* && $(head -c4 "$object" | tail -c3) == ELF ]]; then cp "$object" "$out/objects/"; fi
done
