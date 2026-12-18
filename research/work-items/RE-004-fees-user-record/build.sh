#!/bin/bash
set -euo pipefail
# Run after the fee pair packet. Its source and offline deps stay unchanged.
d=work/fees-user-record
p=research/work-items/RE-004-fees-user-pair
libs=work/fees-trial-nested/deps/release/deps
src=work/fees-user-pair/model.rs
sha256sum "$src"
args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs"
      -Csymbol-mangling-version=v0 -Ccodegen-units=4)
for dep in serde tikv_jemallocator chrono rmp_serde; do
    files=("$libs/lib$dep-"*.rlib)
    test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
    args+=(--extern "$dep=${files[0]}")
done
for x in a b; do
    mkdir -p "$d/$x"
    rustc +1.95.0 "${args[@]}" --crate-type rlib --crate-name model -Cembed-bitcode=yes -o "$d/$x/libmodel.rlib" "$src"
    rustc +1.95.0 "${args[@]}" --crate-name fee -Clto=thin -Csave-temps --out-dir "$d/$x" --extern model="$d/$x/libmodel.rlib" "$p/entry.rs"
    nm -SC "$d/$x/fee" |grep FeeUserState |grep -E 'any_inner|visit_seq::.*SeqDeserializer'
done
