#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
base="$p/../RE-001-node115-foundation-smallmap-content-wave5"
out=work/${1:?fresh directory}
mkdir "$out" "$out/root" "$out/plain" "$out/bare"
export CARGO_HOME="$PWD/$out/home" CARGO_TARGET_DIR="$PWD/$out/target"
cargo +1.95.0 build --release --locked --offline -j 4 --manifest-path "$base/Cargo.toml" -p serde -p serde_json
d=$CARGO_TARGET_DIR/release/deps
serde=("$d"/libserde-*.rlib)
json=("$d"/libserde_json-*.rlib)
for mode in root plain bare; do
    rustc +1.95.0 --edition 2021 --crate-name probe --crate-type bin -Clinker=true \
        -Ccodegen-units=16 -Csymbol-mangling-version=v0 -Coverflow-checks=yes -O \
        --out-dir "$out/$mode" -Cembed-bitcode=yes -Csave-temps -L dependency="$d" \
        --extern serde="${serde[0]}" --extern serde_json="${json[0]}" --cfg "$mode" "$p/probe.rs"
done
