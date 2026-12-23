#!/usr/bin/env bash
set -eu
base=research/work-items/RE-004-fees-rate-array-rmp
for copy in a b control; do
    d=work/fees-array-jem/$copy
    mkdir -p "$d/harness" "$d/rmp"
    cp -r research/work-items/RE-008-node115-reserve-accumulator-serialize/harness/. "$d/harness"
    cp -r src/node115-db/vendor/rmp-0.8.14/. "$d/rmp"
    sed -i 's@../../../../src/node115-db/vendor/rmp-0.8.14@../rmp@' "$d/harness/Cargo.toml"
    cp "$base/rates.rs" "$d/harness/src/main.rs"
    if [ "$copy" != control ]; then
        sed -i '/^pub fn write_f64/i#[inline]' "$d/rmp/src/encode/dec.rs"
    fi
    RUSTFLAGS='-C save-temps' cargo +1.95.0 rustc --offline --locked --release -j3 \
        --manifest-path "$d/harness/Cargo.toml" --target-dir "$d/out" -- \
        -Ccodegen-units=7 -Cllvm-args=-import-instr-limit=75
done
