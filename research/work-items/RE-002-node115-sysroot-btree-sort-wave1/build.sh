#!/bin/bash
# Offline zero-external-dep ThinLTO rebuild of rust-alloc/rust-core BTree and slice::sort FDEs.
set -euo pipefail
p=$(realpath "$(dirname "$0")")
root=$(realpath "$p/../../..")
out=$(realpath -m "${1:-$root/work/sysroot-btree-sort-w1}")
rustc +1.95.0 -Vv
CARGO_TARGET_DIR=$out/test cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
for spec in "mega:probe_mega:16" "sort_u2:probe_sort:2" "sort_u16:probe_sort:16"; do
    IFS=: read -r tag bin cgu <<< "$spec"
    [ ! -e "$out/$tag" ] || { echo "$out/$tag exists" >&2; exit 1; }
    RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$cgu \
        CARGO_TARGET_DIR=$out/$tag/cgu1 cargo +1.95.0 build --release --offline --locked --bin "$bin" --manifest-path "$p/Cargo.toml"
done
