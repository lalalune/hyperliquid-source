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
    # The unit count decides which std generics share a unit with the visitors.
    for units in 1 3; do
        dir=$out/$kind-$units
        rm -rf "${dir:?}"
        mkdir -p "$dir/temps" "$dir/objects"
        flags=("${base[@]}" "${cfg[@]}" "-Ccodegen-units=$units")
        rustc "${flags[@]}" --crate-name root --out-dir "$dir" "$root"
        # Nothing is linked: the leaf functions have no definition.
        rustc "${flags[@]}" -Clto=thin --extern "root=$dir/libroot.rlib" -Clinker=true \
            -Csave-temps --crate-name sets -o "$dir/temps/sets" "$here/sets.rs"
        cp "$dir"/temps/sets.sets.*.rcgu.o "$dir/objects/"
        rm -rf "$dir/temps"
    done
done
rustc "${base[@]}" --test --extern "root=$out/large-1/libroot.rlib" -o "$out/sets-test" "$here/sets.rs"
