#!/usr/bin/env bash
# Usage: build.sh OUTPUT_DIRECTORY
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
rm -rf "$1"
out=$(mkdir -p "$1" && cd "$1" && pwd)
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
# The programs are not linked and never run.
for kind in json rmp; do
    cargo +1.95.0 rustc --manifest-path "$here/Cargo.toml" --bin $kind --offline --locked --release --quiet -j 4 \
        --target-dir "$out/t" -- -Csave-temps -Clinker=true
    mkdir -p "$out/$kind/objects"
    for object in "$out"/t/release/deps/$kind-*.rcgu.o; do
        if [[ $object != *no-opt* ]]; then mv "$object" "$out/$kind/objects/"; fi
    done
done
rm -rf "${out:?}/t"
