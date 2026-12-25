#!/usr/bin/env bash
# Usage: build.sh OUTPUT_DIRECTORY
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
for kind in reference; do
    features=()
    if [[ $kind == reference ]]; then features=(--features drop_by_reference); fi
    rm -rf "${out:?}/$kind"
    # Nothing is linked: the allocator has no definition.
    cargo +1.95.0 rustc --manifest-path "$here/Cargo.toml" --offline --locked --release --quiet \
        --bin drop_only --target-dir "$out/$kind" "${features[@]}" -- -Csave-temps -Clinker=true
    mkdir "$out/$kind/objects"
    cp "$out/$kind"/release/deps/drop_only-*.rcgu.o "$out/$kind/objects/"
    rm -f "$out/$kind"/objects/*no-opt*
done
