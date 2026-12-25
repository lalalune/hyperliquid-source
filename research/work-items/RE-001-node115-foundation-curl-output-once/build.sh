#!/usr/bin/env bash
# Usage: build.sh OUTPUT_DIRECTORY [CODEGEN_UNITS]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
export RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${2:-2}
rm -rf "${out:?}/build" "${out:?}/objects"
(cd "$here/harness" && cargo +1.95.0 build --release --offline --locked --quiet --target-dir "$out/build")
mkdir "$out/objects"
for object in "$out/build"/release/deps/driver-*.rcgu.o; do
    if [[ $object != *no-opt* && $(head -c4 "$object" | tail -c3) == ELF ]]; then cp "$object" "$out/objects/"; fi
done
