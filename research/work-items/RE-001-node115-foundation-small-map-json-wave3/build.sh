#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
for kind in value reference drop_ref; do
    rm -rf "${out:?}/$kind"
    if [[ $kind == value ]]; then
        cargo +1.95.0 rustc --manifest-path "$here/Cargo.toml" --offline --locked --release --quiet             --bin json_small_map_w3 --target-dir "$out/$kind" -- -Csave-temps -Clinker=true
        mkdir "$out/$kind/objects"
        cp "$out/$kind"/release/deps/json_small_map_w3-*.rcgu.o "$out/$kind/objects/"
    elif [[ $kind == reference ]]; then
        cargo +1.95.0 rustc --manifest-path "$here/Cargo.toml" --offline --locked --release --quiet             --bin json_small_map_w3 --features drop_by_reference --target-dir "$out/$kind" -- -Csave-temps -Clinker=true
        mkdir "$out/$kind/objects"
        cp "$out/$kind"/release/deps/json_small_map_w3-*.rcgu.o "$out/$kind/objects/"
    else
        cargo +1.95.0 rustc --manifest-path "$here/Cargo.toml" --offline --locked --release --quiet             --bin drop_only --features drop_by_reference --target-dir "$out/$kind" -- -Csave-temps -Clinker=true
        mkdir "$out/$kind/objects"
        cp "$out/$kind"/release/deps/drop_only-*.rcgu.o "$out/$kind/objects/"
    fi
    rm -f "$out/$kind"/objects/*no-opt*
done
