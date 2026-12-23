#!/usr/bin/env bash
# Usage: build.sh OUTPUT_DIRECTORY (first mode only: the 0x1e.. band of the reader crate)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
for kind in first; do
    features=()
    if [[ $kind == second ]]; then features=(--features second); fi
    rm -rf "${out:?}/${kind:?}"
    # Nothing is linked: the allocator has no definition.
    cargo +1.95.0 rustc --manifest-path "$here/Cargo.toml" --offline --locked --release --quiet \
        --target-dir "$out/$kind" "${features[@]}" -- -Csave-temps -Clinker=true
    mkdir "$out/$kind/objects"
    for object in "$out/$kind"/release/deps/json_struct_readers-*.rcgu.o; do
        if [[ $object != *no-opt* ]]; then cp "$object" "$out/$kind/objects/"; fi
    done
done
