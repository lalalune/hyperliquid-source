#!/usr/bin/env bash
# Usage: build.sh OUTPUT_DIRECTORY
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
for kind in second third json; do
    rm -rf "${out:?}/${kind:?}"
    # The program is not linked and never run.
    cargo +1.95.0 rustc --manifest-path "$here/$kind/Cargo.toml" --offline --locked --release --quiet -j 4 \
        --target-dir "$out/$kind" -- -Csave-temps -Clinker=true
    mkdir "$out/$kind/objects"
    for object in "$out/$kind"/release/deps/vote_msgpack-*.rcgu.o; do
        if [[ $object != *no-opt* ]]; then cp "$object" "$out/$kind/objects/"; fi
    done
    rm -rf "${out:?}/$kind/release"
done
