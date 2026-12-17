#!/usr/bin/env bash
# Usage: build.sh OUTPUT_DIRECTORY
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
build() { # NAME CODEGEN_UNITS [CARGO_OPTIONS]
    local name=$1; export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$2; shift 2
    rm -rf "${out:?}/$name"
    # Nothing is linked: the allocator has no definition.
    cargo +1.95.0 rustc --manifest-path "$here/Cargo.toml" --offline --locked --release --quiet \
        --target-dir "$out/$name" "$@" -- -Csave-temps -Clinker=true
    mkdir "$out/$name/objects"
    cp "$out/$name"/release/deps/json_small_map_w4-*.rcgu.o "$out/$name/objects/"
    rm -f "$out/$name"/objects/*no-opt*
}
build value 4
build reference 4 --features drop_by_reference
build value_split 6
