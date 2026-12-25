#!/bin/bash
# Compile the probe; it is never run. Usage: build.sh OUTPUT_DIRECTORY.
# OUT/objects receives the post-ThinLTO objects. OUT/control is the vault row without the company tree.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
root=$(realpath "$packet/../../..")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
rm -rf "$out"; mkdir -p "$out"
cd "$packet"
args=(+1.95.0 --edition=2024 --target=x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=on)
build() {
    local dir=$1 units=$2; shift 2
    mkdir -p "$dir"
    rustc "${args[@]}" -Ccodegen-units="$units" --out-dir "$dir" --crate-name rows --crate-type=lib \
        -Clinker-plugin-lto "$@" probe/rows.rs
    # The jemalloc-shaped allocator lives in the final crate, as in RE-001-node115-l1map-composite-rows.
    rustc "${args[@]}" -Ccodegen-units=16 --out-dir "$dir" --crate-type=cdylib -Clto=thin -Csave-temps \
        --extern rows="$dir/librows.rlib" "$root/research/work-items/RE-001-node115-l1map-composite-rows/driver.rs"
    rm -f "$dir"/*.bc "$dir"/*.so
}
build "$out/objects/vault" 5 --cfg company
build "$out/control/vault" 5
