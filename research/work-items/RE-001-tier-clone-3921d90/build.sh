#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
root=work/${1:?fresh build name}
mkdir "$root"
build() {
    local out="$root/$1"
    mkdir "$out" "$out/objects"

    rustc +1.95.0 --edition=2024 -O --target x86_64-unknown-linux-gnu -Ccodegen-units=4 --cfg "$2" -Adead_code \
        -Csymbol-mangling-version=v0 -Coverflow-checks=yes --out-dir "$out" -Cembed-bitcode=yes \
        --crate-name state --crate-type bin -Csave-temps -Clto=thin -Clinker=true "$p/lib.rs"
    cp "$out"/state.state*.rcgu.o "$out/objects/"
}
build tier tier
build control control
