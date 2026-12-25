#!/usr/bin/env bash
set -euo pipefail
root=$PWD
p=research/work-items/RE-009-i3910-dirs36
out=$(realpath -m "$1")
mkdir -p "$out"
input="$p/main.rs"
if [[ "$#" = 2 ]]; then
    [[ "$2" = short ]] || exit 2
    input="$p/short.rs"
fi
jem=research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs
rustc +1.95.0 -vV
lib=$(rustc +1.95.0 --print target-libdir)
sha256sum "$input" "$jem" "$lib"/lib{core,alloc,std}-*.rlib
flags=(--remap-path-prefix="$root=/src" --out-dir "$out" -C opt-level=3 -C codegen-units=16 -C overflow-checks=yes -C relocation-model=pie)
rustc +1.95.0 --edition=2021 --crate-name jem_abi --crate-type rlib -C embed-bitcode=yes "$jem" "${flags[@]}"
rustc +1.95.0 --edition=2024 --crate-name dirs --extern jem_abi="$out/libjem_abi.rlib" -C lto=thin -C save-temps "$input" "${flags[@]}"
cd "$out"
sha256sum dirs*.{std,alloc,core}-*.rcgu.o dirs*.dirs.*.rcgu.o
