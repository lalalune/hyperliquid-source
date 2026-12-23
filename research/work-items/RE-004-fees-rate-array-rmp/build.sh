#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
for copy in a b; do
    for limit in 100 75; do
        dir=work/fees-rate-array/$copy-$limit
        units=7
        if [ "$limit" = 75 ]; then units=5; fi
        mkdir -p "$dir/harness"
        cp -r research/work-items/RE-004-node115-fee-day-parent-owned-rmp/harness/. "$dir/harness"
        cp "$p/rates.rs" "$dir/harness/src/main.rs"
        RUSTFLAGS='-C save-temps' cargo +1.95.0 rustc --release --locked --offline -j4 \
            --manifest-path "$dir/harness/Cargo.toml" --target-dir "$dir/out" -- \
            -Ccodegen-units=$units -Cllvm-args=-import-instr-limit=$limit
    done
done
