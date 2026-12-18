#!/usr/bin/env bash
set -eu
d=$1
python3 -B research/work-items/RE-001-foundation-kind-json/stage.py "$d/h"
sed -i 's/Token, Wei/TwapId, book::WaitingTwap<book::PerpMarket>/g' "$d/h/l/src/lib.rs"
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=5
export RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0'
for i in 1 2; do
    cargo +1.95.0 rustc --offline --locked --release --target x86_64-unknown-linux-gnu \
        --target-dir "$d/$i" --manifest-path "$d/h/b/Cargo.toml" -- -Cllvm-args=-import-instr-limit=60
done
