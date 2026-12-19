#!/usr/bin/env bash
# Usage: build.sh OUTPUT_DIRECTORY CODEGEN_UNITS
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
triple=x86_64-unknown-linux-gnu
export RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps -Clinker=true" CARGO_INCREMENTAL=0
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$2
rm -rf "${out:?}/build" "${out:?}/objects"
# Nothing is linked: the allocator has no definition.
(cd "$here/harness" && cargo +1.95.0 build --release --offline --locked --quiet --target "$triple" --target-dir "$out/build")
mkdir "$out/objects"
for object in "$out/build/$triple"/release/deps/*.rcgu.o; do
    # Dependencies leave LLVM bitcode under the same suffix.
    if [[ $object != *no-opt* && $(head -c4 "$object" | tail -c3) == ELF ]]; then cp "$object" "$out/objects/"; fi
done
