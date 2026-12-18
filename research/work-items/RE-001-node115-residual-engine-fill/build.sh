#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
for pass in first repeat; do
    d=${1:?fresh work folder}/$pass
    mkdir -p "$d"
    flags=(--edition=2024 -O -Cembed-bitcode=yes --target x86_64-unknown-linux-gnu
           -Ccodegen-units=2 -Csymbol-mangling-version=v0 -Coverflow-checks=yes --out-dir "$d")
    rustc +1.95.0 "${flags[@]}" --crate-name engine --crate-type rlib "$p/engine.rs"
    rustc +1.95.0 "${flags[@]}" --crate-name user --crate-type bin --extern engine="$d/libengine.rlib" \
        -Clto=thin -Csave-temps -Clinker=true "$p/../RE-001-engine-cleanup-38f92a0/driver.rs"
done
