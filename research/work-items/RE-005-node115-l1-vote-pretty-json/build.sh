#!/usr/bin/env bash
# Usage: build.sh OUTPUT_DIRECTORY
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
rm -rf "$1"
out=$(mkdir -p "$1/first/objects" "$1/second/objects" && cd "$1" && pwd)
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
for kind in first second; do
    flags=(-Csave-temps -Clinker=true)
    if [[ $kind == second ]]; then flags+=(--cfg second); fi
    # The program is not linked and never run.
    cargo +1.95.0 rustc --manifest-path "$here/Cargo.toml" --offline --locked --release --quiet -j 4 \
        --target-dir "$out/t" -- "${flags[@]}"
    for object in "$out"/t/release/deps/l1_vote_json-*.rcgu.o; do
        if [[ $object != *no-opt* ]]; then mv "$object" "$out/$kind/objects/"; fi
    done
    rm -f "$out"/t/release/deps/l1_vote_json-*
done
rm -rf "${out:?}/t"
