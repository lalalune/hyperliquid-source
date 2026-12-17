#!/usr/bin/env bash
# Usage: build.sh OUTPUT_DIRECTORY
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
rm -rf "${out:?}/target" "${out:?}/objects"
# Nothing is linked: the allocator has no definition.
cargo +1.95.0 rustc --manifest-path "$here/Cargo.toml" --offline --locked --release --quiet \
    --target-dir "$out/target" --features second -- -Csave-temps -Clinker=true
mkdir "$out/objects"
for object in "$out"/target/release/deps/p16_json_readers-*.rcgu.o; do
    if [[ $object != *no-opt* ]]; then cp "$object" "$out/objects/"; fi
done
