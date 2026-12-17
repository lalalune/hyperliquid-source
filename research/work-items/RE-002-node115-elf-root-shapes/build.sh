#!/usr/bin/env bash
# Usage: build.sh OUTPUT_DIRECTORY
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$here/root.rs
out=$1
base=(+1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=true -Aunexpected_cfgs)
for kind in large small; do
    cfg=()
    if [[ $kind == small ]]; then cfg=(--cfg small_payload); fi
    dir=$out/$kind
    rm -rf "${dir:?}"
    mkdir -p "$dir/temps" "$dir/objects"
    flags=("${base[@]}" "${cfg[@]}" "-Ccodegen-units=1")
    rustc "${flags[@]}" --crate-name root --out-dir "$dir" "$root"
    # Nothing is linked: the leaf functions have no definition.
    rustc "${flags[@]}" -Clto=thin --extern "root=$dir/libroot.rlib" -Clinker=true \
        -Csave-temps --crate-name shapes -o "$dir/temps/shapes" "$here/shapes.rs"
    cp "$dir"/temps/shapes.shapes.*.rcgu.o "$dir/objects/"
    rm -rf "$dir/temps"
done
rustc "${base[@]}" --test --extern "root=$out/large/libroot.rlib" -o "$out/shapes-test" "$here/shapes.rs"
