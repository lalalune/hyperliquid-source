#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-i3910-clone38
out=$(realpath -m "$1")
mkdir -p "$out/objects"
export SELECTED=$out/objects TMPDIR=$out
abi=research/work-items/RE-009-i3910-treemap37/adapter.rs
cp "$p/collect.sh" "$out/collect.sh"
chmod +x "$out/collect.sh"
rustc +1.95.0 -vV
lib=$(rustc +1.95.0 --print target-libdir)
sha256sum "$p/clone.rs" "$abi" "$p/collect.sh" "$lib"/lib{core,alloc,std}-*.rlib
flags=(--remap-path-prefix="$PWD=/src" --remap-path-prefix="$out=/tmp/objects" --out-dir "$out" -C opt-level=3 -C codegen-units=6 -C overflow-checks=yes -C relocation-model=pie)
rustc +1.95.0 --edition=2021 --crate-name jem_abi --crate-type rlib -C embed-bitcode=yes "$abi" "${flags[@]}"
rustc +1.95.0 --edition=2021 --crate-name clone_maps --extern jem_abi="$out/libjem_abi.rlib" -C lto=thin -C linker="$out/collect.sh" -C linker-flavor=gcc -C symbol-mangling-version=v0 "$p/clone.rs" "${flags[@]}"
cd "$SELECTED"; sha256sum *.o
