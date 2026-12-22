#!/bin/bash
# From the repository root. The driver is compiled but never linked or run.
set -euo pipefail
p=$(dirname "$0")
base=research/work-items/RE-001-node115-foundation-smallmap-content-wave5
out=work/${1:?new directory name}
mkdir "$out"
rustc +1.95.0 -Vv
sha256sum "$base/Cargo.lock" "$base/Cargo.toml" "$p/../RE-001-node115-l1map-sampler/jem.rs"
sha256sum "$p/../RE-001-node115-residual-delayed-visitor/layout.rs"
sha256sum "$p/../RE-001-delayed-json-38aeb70/row.rs"
export CARGO_HOME="$PWD/$out/home" CARGO_TARGET_DIR="$PWD/$out/target"
cargo +1.95.0 build -j4 --release --locked --offline --manifest-path "$base/Cargo.toml" -p serde -p serde_json -p rmp-serde
d="$CARGO_TARGET_DIR/release/deps"
flags=(--edition=2021 -Csymbol-mangling-version=v0 -Coverflow-checks=yes -Cembed-bitcode=yes -O
       -L dependency="$d" --extern serde="$(echo "$d"/libserde-*.rlib)" --extern rmp_serde="$(echo "$d"/librmp_serde-*.rlib)")
for name in both control; do
    dir="$out/$name"
    mkdir "$dir"
    rustc +1.95.0 "${flags[@]}" --crate-type rlib --out-dir "$dir" "$p/../RE-001-delayed-json-38aeb70/row.rs"
    rustc +1.95.0 "${flags[@]}" --cfg "$name" --extern row="$dir/librow.rlib" -Ccodegen-units=16 \
        -Clto=thin -Csave-temps -Clinker=true --out-dir "$dir" "$p/rows.rs"
done
