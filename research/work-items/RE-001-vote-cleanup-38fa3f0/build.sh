#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
d=work/${1:?fresh output}
mkdir "$d" "$d/objects" "$d/source"
ref=research/work-items/RE-001-node115-alt-vote-ordering
cp "$p/lib.rs" "$d/source/"
# Model shared cleanup for cases 8, 12 and 14. No value construction.
case "${2:-shared}" in
    shared) sed 's/J_(L1Map<Text, u8>)/J_(L1Map<Text, bool>)/' "$ref/src/action.rs" >"$d/source/action.rs" ;;
    separate) cp "$ref/src/action.rs" "$d/source/action.rs" ;;
    *) exit 2 ;;
esac
flags=(--target x86_64-unknown-linux-gnu --edition=2024 -O -Cembed-bitcode=yes)
rustc +1.95.0 "${flags[@]}" --crate-name base_types --crate-type rlib \
    "$ref/base-types/src/lib.rs" -o "$d/libbase_types.rlib"
flags+=(-Ccodegen-units=8 -Csymbol-mangling-version=v0 -Coverflow-checks=yes --out-dir "$d")
rustc +1.95.0 "${flags[@]}" --crate-name vote --crate-type rlib \
    "$d/source/lib.rs" --extern base_types="$d/libbase_types.rlib"
rustc +1.95.0 "${flags[@]}" --crate-name user --crate-type bin -Ldependency="$d" \
    --extern vote="$d/libvote.rlib" -Clto=thin -Csave-temps -Clinker=true "$p/driver.rs"
cp "$d"/user.vote*.rcgu.o "$d/objects/"
