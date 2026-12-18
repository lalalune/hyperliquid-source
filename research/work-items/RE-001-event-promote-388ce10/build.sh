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
    rustc +1.95.0 "${flags[@]}" --crate-name state --crate-type rlib "$@" "$p/${src:-lib}.rs"
    rustc +1.95.0 "${flags[@]}" --crate-name driver --crate-type bin -Csave-temps -Clto=thin \
        -Clinker=true --extern state="$out/libstate.rlib" "$root/driver.rs"
    cp "$out"/driver.state*.rcgu.o "$out/objects/"
}
build account 12 --cfg account
build bridge 6 --cfg bridge
build boolean 12 --cfg account --cfg boolean
build extra 6 --cfg bridge --cfg extra
src=proposal build votes 8
src=proposal build fewer 6
src=optional build optional 8
src=optional build plain 8 --cfg plain
