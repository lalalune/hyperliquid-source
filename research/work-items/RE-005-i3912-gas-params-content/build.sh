#!/usr/bin/env bash
# Usage: build.sh OUTPUT_DIRECTORY
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
rm -rf "$1"
out=$(mkdir -p "$1/objects" && cd "$1" && pwd)
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
# The program is not linked and never run.
cargo +1.95.0 rustc --manifest-path "$here/Cargo.toml" --offline --locked --release --quiet -j 4 \
    --target-dir "$out/t" -- -Csave-temps -Clinker=true
for object in "$out"/t/release/deps/gas_params_content-*.rcgu.o; do
    if [[ $object != *no-opt* ]]; then mv "$object" "$out/objects/"; fi
done
rm -rf "${out:?}/t"
