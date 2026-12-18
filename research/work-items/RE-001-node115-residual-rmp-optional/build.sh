#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
base=research/work-items/RE-011-node115-evm-block-writers
for mode in stock isolated; do
    r=$1/$mode
    mkdir -p "$r"
    cp -R "$base/harness" "$r/"
    if [ "$mode" = isolated ]; then
        cp -R src/node-runtime/vendor/rmp-serde-1.3.0 "$r/rmp-serde"
        sed -i '420s/inline]/inline(never)]/' "$r/rmp-serde/src/encode.rs"
        sed -i 's|../../../../src/node-runtime/vendor/rmp-serde-1.3.0|../rmp-serde|' "$r/harness/Cargo.toml"
    fi
    cargo +1.95.0 rustc --offline --release --locked -j 4 \
        --manifest-path "$r/harness/Cargo.toml" --target-dir "$r/target" \
        -p evm_ser_bin -- -Ccodegen-units=16
    d=$r/target/release/deps
    serde=("$d"/libserde-*.rlib)
    rmp=("$d"/librmp_serde-*.rlib)
    compile() {
        mkdir -p "$r/$1"
        rustc +1.95.0 -O --edition=2021 -Coverflow-checks=yes -Clto=thin \
            -Cllvm-args=-threads=4 -Csave-temps -Clinker=true -Ldependency="$d" \
            --extern serde="$serde" --extern rmp_serde="$rmp" --crate-name=opt \
            --out-dir="$r/$1" -Ccodegen-units="$2" "$p/$3.rs"
    }
    if [ "$mode" = stock ]; then
        compile adapter 16 stock
    else
        compile field 3 fields
        compile control 16 fields
    fi
done
