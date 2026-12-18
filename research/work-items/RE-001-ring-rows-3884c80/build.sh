#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
root=work/${1:?fresh build name}
mkdir "$root"
echo 'fn main() { state::anchor() }' >"$root/driver.rs"
build() {
    local out="$root/$1"
    mkdir "$out" "$out/objects"
    local flags=(--edition=2024 -O --target x86_64-unknown-linux-gnu -Ccodegen-units=$2
        -Csymbol-mangling-version=v0 -Coverflow-checks=yes --out-dir "$out" -Cembed-bitcode=yes)
    shift 2
    rustc +1.95.0 "${flags[@]}" --crate-name state --crate-type rlib "$@" "$p/lib.rs"
    rustc +1.95.0 "${flags[@]}" --crate-name driver --crate-type bin -Csave-temps -Clto=thin \
        -Clinker=true --extern state="$out/libstate.rlib" "$root/driver.rs"
    cp "$out"/driver.state*.rcgu.o "$out/objects/"
}
build nested 8 --cfg nested --cfg shared
build tagged 6 --cfg tagged
build single 8 --cfg nested
build reversed 6 --cfg tagged --cfg reversed
