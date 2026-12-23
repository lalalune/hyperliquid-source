#!/bin/bash
set -eu
p=$(dirname "$0")
d=$(mktemp -d work/deque.XXXXXX)
r=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0)
rustc +1.95.0 --version
"${r[@]}" --crate-type=rlib --crate-name=size_model -Cembed-bitcode=yes -Ccodegen-units=1 "$p/model.rs" -o "$d/libsize_model.rlib"
for profile in sink default; do
    flags=()
    if [[ $profile == sink ]]; then flags=(-Cpasses=sink); fi
    mkdir "$d/$profile"
    "${r[@]}" "${flags[@]}" --crate-type=bin --crate-name=record -Clto=thin -Ccodegen-units=6 -Csave-temps --extern size_model="$d/libsize_model.rlib" --emit=obj --out-dir "$d/$profile" "$p/record.rs"
    python3 "$p/verify.py" "$d/$profile"
done
