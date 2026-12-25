#!/usr/bin/env bash
# Equivalent to RE-009-i3910-selector-place/replay.py's compile_pair.
set -euo pipefail
src=research/work-items/RE-009-i3910-storage-dec24-snapshot-convert/harness
out=$(realpath -m "$1")
mkdir -p "$out"
rustc +1.95.0 -vV
sha256sum "$src"/{conv.rs,lib.rs,jem_shim.rs}
flags=(+1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 -Awarnings)
args=()
for lib in jem_shim size_model; do
    file=lib.rs
    if test "$lib" = jem_shim;then file=jem_shim.rs;fi
    rustc "${flags[@]}" --crate-type=rlib --crate-name="$lib" -Cembed-bitcode=yes -o "$out/lib$lib.rlib" "$src/$file"
    args+=(--extern "$lib=$out/lib$lib.rlib")
done
rustc "${flags[@]}" --crate-type=bin --crate-name=app -Clto=thin -Ccodegen-units=3 -Csave-temps "${args[@]}" --out-dir "$out" "$src/conv.rs"
cd "$out"
sha256sum app.app.*.rcgu.o
