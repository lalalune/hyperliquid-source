#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
out=work/${1:?fresh build name}
target=x86_64-unknown-linux-gnu
mkdir "$out" "$out/objects"
manifest=research/work-items/RE-009-node115-archive-value-ownership/Cargo.toml
CARGO_TARGET_DIR="$PWD/$out" cargo +1.95.0 build --locked --offline --release -j 4 \
    --manifest-path "$manifest" --target "$target" -p alloy-consensus
dir="$out/$target/release"
flags=(--edition=2024 --target "$target" -O -Coverflow-checks=yes -Csymbol-mangling-version=v0
       -Cembed-bitcode=yes -Ccodegen-units="${2:-4}" -Ldependency="$out/release/deps"
       -Ldependency="$dir/deps" --out-dir "$out")
rustc +1.95.0 "${flags[@]}" --crate-type rlib --extern alloy_consensus="$dir/liballoy_consensus.rlib" "$p/tx.rs"
rustc +1.95.0 "${flags[@]}" --crate-type bin --crate-name driver -Clto=thin -Csave-temps -Clinker=true \
    --extern tx="$out/libtx.rlib" "$p/driver.rs"
cp "$out"/driver.tx*.rcgu.o "$out/objects/"
