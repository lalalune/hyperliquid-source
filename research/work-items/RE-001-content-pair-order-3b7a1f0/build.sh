#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
out=work/${1:?fresh directory}
mkdir "$out"
base=research/work-items/RE-001-node115-foundation-smallmap-content-wave5
export CARGO_HOME="$PWD/$out/home" CARGO_TARGET_DIR="$PWD/$out/target"
cargo +1.95.0 build -j4 --release --locked --offline --manifest-path "$base/Cargo.toml" -p serde -p serde_json -p rmp-serde
d=$CARGO_TARGET_DIR/release/deps
for kind in scalar text; do
    for error in json rmp; do
        for level in 1 2 shared; do
            folder="$out/$kind-$error-$level"
            mkdir "$folder"
            opts=()
            if [ "$level" = 1 ]; then opts=(-Zmir-opt-level=1); fi
            if [ "$level" = shared ]; then opts=(-Zmir-opt-level=1 --cfg shared); fi
            RUSTC_BOOTSTRAP=1 rustc +1.95.0 --edition 2021 --crate-name probe --crate-type bin \
                -Clinker=true -Ccodegen-units=4 -Csymbol-mangling-version=v0 -Coverflow-checks=yes \
                -O --out-dir "$folder" -Cembed-bitcode=yes -Csave-temps -L dependency="$d" \
                --extern serde="$(echo "$d"/libserde-*.rlib)" --extern serde_json="$(echo "$d"/libserde_json-*.rlib)" \
                --extern rmp_serde="$(echo "$d"/librmp_serde-*.rlib)" --cfg "$kind" --cfg "$error" \
                "${opts[@]}" "$p/probe.rs"
        done
    done
done
