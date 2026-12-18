#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
root=work/${1:?fresh build name}
mkdir "$root"
triple=x86_64-unknown-linux-gnu
build() {
    local out="$root/$1" src="$p/$2.rs"
    mkdir "$out" "$out/objects"
    local flags=(--edition=2024 -O --target "$triple" -Cembed-bitcode=yes -Ccodegen-units="$3"
        -Csymbol-mangling-version=v0 -Coverflow-checks=yes --out-dir "$out")
    rustc +1.95.0 "${flags[@]}" --crate-name state --crate-type rlib "$src" "${@:4}"
    rustc +1.95.0 "${flags[@]}" --crate-name user --crate-type bin --extern state="$out/libstate.rlib" \
        -Clto=thin -Csave-temps -Clinker=true "$p/driver.rs" "${@:4}"
    cp "$out"/user.state*.rcgu.o "$out/objects/"
}
build base state 2
build bad state 2 --cfg control
