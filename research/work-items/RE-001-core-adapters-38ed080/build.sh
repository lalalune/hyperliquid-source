#!/usr/bin/env bash
# Static objects only. No linking to the target.
set -euo pipefail
p=$(dirname "$0")
d=work/${1:?fresh build name}
mkdir "$d"
mkdir "$d/objects"
v=src/node115-l1-block-number-precompile/vendor
rustc +1.95.0 --edition=2021 --crate-name ruint_macro --crate-type proc-macro --extern proc_macro \
    "$v/ruint-macro-1.2.1/src/lib.rs" -o "$d/libruint_macro.so"
rust=(rustc +1.95.0 --edition=2024 --target x86_64-unknown-linux-gnu -O -Csymbol-mangling-version=v0)
"${rust[@]}" --crate-name ruint --crate-type rlib --cfg 'feature="alloc"' --cfg 'feature="std"' \
    "$v/ruint-1.21.1/src/lib.rs" --extern ruint_macro="$d/libruint_macro.so" -o "$d/libruint.rlib"
"${rust[@]}" --crate-name adapter --crate-type lib -Ldependency="$d" --extern ruint="$d/libruint.rlib" \
    --emit=obj "$p/uint.rs" -o "$d/objects/uint.o"
"${rust[@]}" --crate-name cleanup --crate-type lib -Coverflow-checks=yes \
    --emit=obj "$p/drop.rs" -o "$d/objects/drop.o"
flags=(-Cembed-bitcode=yes -Ccodegen-units=4 -Coverflow-checks=yes --out-dir "$d")
"${rust[@]}" "${flags[@]}" --crate-name star --crate-type rlib "$p/star.rs"
"${rust[@]}" "${flags[@]}" --crate-name user --crate-type bin --extern star="$d/libstar.rlib" \
    -Clto=thin -Csave-temps -Clinker=true "$p/driver.rs"
cp "$d"/user.star*.rcgu.o "$d/objects/"
