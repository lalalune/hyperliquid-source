#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
root=work/${1:?fresh build name}
mkdir "$root"
build() {
    local out="$root/$1" units="$2"
    shift 2
    mkdir "$out" "$out/objects"
    rustc +1.95.0 --edition=2024 -O --target x86_64-unknown-linux-gnu -Cembed-bitcode=yes \
        -Ccodegen-units="$units" -Csymbol-mangling-version=v0 -Coverflow-checks=yes --out-dir "$out" \
        --crate-name state --crate-type bin -Clto=thin -Csave-temps -Clinker=true "$p/state.rs" "$@"
    cp "$out"/state.state*.rcgu.o "$out/objects/"
}
build probe 2
build single 1
build split 4
