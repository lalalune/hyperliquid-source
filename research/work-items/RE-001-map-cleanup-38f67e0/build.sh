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
    if [[ $2 = state ]]; then
        flags+=(-L dependency="$dep" -L dependency="$root/idx/release/deps"
            --extern indexmap="$(echo "$dep"/libindexmap-*.rlib)")
    fi
    rustc +1.95.0 "${flags[@]}" --crate-name state --crate-type rlib "$src" "${@:4}"
    rustc +1.95.0 "${flags[@]}" --crate-name user --crate-type bin --extern state="$out/libstate.rlib" \
        -Clto=thin -Csave-temps -Clinker=true "$p/driver.rs" "${@:4}"
    cp "$out"/user.state*.rcgu.o "$out/objects/"
}
build outer state 8
build inner pair 2
build control pair 2 -Copt-level=2
build moved state 8 --cfg moved
