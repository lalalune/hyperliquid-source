#!/usr/bin/env bash
# Usage: build.sh OUTPUT_DIRECTORY [CODEGEN_UNITS]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${2:-8}
for kind in gossip small; do
    features=()
    if [[ $kind == small ]]; then features=(--features small); fi
    rm -rf "${out:?}/${kind:?}"
    # Nothing is linked: the allocator has no definition. The program is never run.
    cargo +1.95.0 rustc --manifest-path "$here/Cargo.toml" --offline --locked --release --quiet \
        --target-dir "$out/$kind" "${features[@]}" -- -Csave-temps -Clinker=true
    mkdir "$out/$kind/objects"
    for object in "$out/$kind"/release/deps/third_json_readers-*.rcgu.o; do
        if [[ $object != *no-opt* ]]; then cp "$object" "$out/$kind/objects/"; fi
    done
done
