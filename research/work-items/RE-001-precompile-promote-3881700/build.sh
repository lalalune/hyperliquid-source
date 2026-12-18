#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
root=work/${1:?fresh build name}
mkdir "$root"
echo 'fn main() { state::anchor() }' >"$root/driver.rs"
rustc +1.95.0 --edition=2021 -O --target x86_64-unknown-linux-gnu -Cembed-bitcode=yes \
    -Coverflow-checks=yes -Csymbol-mangling-version=v0 --crate-type rlib --crate-name bytes \
    --out-dir "$root" src/node115-l1-block-number-precompile/vendor/bytes-1.11.1/src/lib.rs
build() {
    local out="$root/$1"
    mkdir "$out" "$out/objects"
    local flags=(--edition=2024 -O --target x86_64-unknown-linux-gnu -Ccodegen-units=$2
        -Csymbol-mangling-version=v0 -Coverflow-checks=yes --out-dir "$out" -Cembed-bitcode=yes)
    rustc +1.95.0 "${flags[@]}" --crate-name state --crate-type rlib "$p/lib.rs" --extern bytes="$root/libbytes.rlib"
    rustc +1.95.0 "${flags[@]}" -L dependency="$root" --crate-name driver --crate-type bin -Csave-temps -Clto=thin \
        -Clinker=true --extern state="$out/libstate.rlib" "$root/driver.rs"
    cp "$out"/driver.state*.rcgu.o "$out/objects/"
}
build probe 12
build plain 6
