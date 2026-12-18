#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
root=work/${1:?fresh build name}
mkdir "$root"
build() {
    local out="$root/$1$2"
    mkdir "$out" "$out/objects"
    rustc +1.95.0 --edition=2024 -O --target x86_64-unknown-linux-gnu -Ccodegen-units="$2" \
        -Csymbol-mangling-version=v0 -Coverflow-checks=yes --out-dir "$out" -Cembed-bitcode=yes \
        --crate-name state --crate-type bin -Csave-temps -Clto=thin -Clinker=true "$p/$1.rs"
    cp "$out"/state.state*.rcgu.o "$out/objects/"
}
build template 4
build member 8
build optional 4
build optional 2
