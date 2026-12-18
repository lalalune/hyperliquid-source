#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
root=work/${1:?fresh build name}
mkdir "$root"
triple=x86_64-unknown-linux-gnu
RUSTFLAGS="-Cembed-bitcode=yes --remap-path-prefix=$PWD=. -Csymbol-mangling-version=v0" \
cargo +1.95.0 build --manifest-path research/work-items/RE-001-node115-fam-a-type-drop-glue/harness/Cargo.toml \
    --target "$triple" --target-dir "$root/idx" --release -p indexmap --locked --offline -j4
dep="$root/idx/$triple/release/deps"
build() {
    local out="$root/$1" src="$p/$2.rs"
    mkdir "$out" "$out/objects"
    local flags=(--edition=2024 -O --target "$triple" -Cembed-bitcode=yes -Ccodegen-units="$3"
        -Csymbol-mangling-version=v0 -Coverflow-checks=yes --out-dir "$out")
    flags+=(-L dependency="$dep" -L dependency="$root/idx/release/deps"
        --extern indexmap="$(echo "$dep"/libindexmap-*.rlib)")
    rustc +1.95.0 "${flags[@]}" --crate-name state --crate-type bin -Clto=thin \
        -Csave-temps -Clinker=true "$src" "${@:4}"
    cp "$out"/state.state*.rcgu.o "$out/objects/"
}
build first state 4
build second state 4 --cfg second
build moved state 4 --cfg control
