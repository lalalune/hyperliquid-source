#!/bin/bash
# Four offline ThinLTO builds; every crate comes from trees in this repository.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/deps-alloy-serde}")
rustc +1.95.0 -Vv
one() {
    rm -rf "${out:?}/$1"
    RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$2 \
        CARGO_TARGET_DIR=$out/$1 cargo +1.95.0 build --release --offline --locked --features "$3" \
        --manifest-path "$p/Cargo.toml"
}
all=pack-slice,pack-read,json-str,json-slice,json-value,encode,wrapped
one all64 64 $all
one all8 8 $all
one pack4 4 pack-slice
one json16 16 json-str
