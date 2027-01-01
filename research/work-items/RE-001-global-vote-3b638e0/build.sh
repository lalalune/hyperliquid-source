#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
p=$(dirname "$0")
root=work/${1:?fresh build name}
mkdir "$root"
flags=(--edition=2024 -O --target x86_64-unknown-linux-gnu -Csymbol-mangling-version=v0 -Coverflow-checks=yes)
rustc +1.95.0 "${flags[@]}" --crate-type rlib --crate-name base_types \
    research/work-items/RE-001-node115-alt-vote-ordering/base-types/src/lib.rs -o "$root/libbase_types.rlib"
build() {
    local out="$root/$1"
    mkdir "$out" "$out/objects"
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=4 --out-dir "$out" -Cembed-bitcode=yes \
        --crate-name state --crate-type bin -Csave-temps -Clto=thin -Clinker=true \
        --extern base_types="$root/libbase_types.rlib" "$p/global.rs" "${@:2}"
    cp "$out"/state.state*.rcgu.o "$out/objects/"
}
build global
build control --cfg control
