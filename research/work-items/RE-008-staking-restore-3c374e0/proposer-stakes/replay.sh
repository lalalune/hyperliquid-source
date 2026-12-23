#!/bin/bash
set -eu
r=research/work-items/RE-008-staking-restore-3c374e0/proposer-stakes
s=src/node115-staking
python3 "$r/check.py" | diff - "$r/static.log"
python3 "$r/../jail-predecessor/check.py" | diff - "$r/../jail-predecessor/static.log"
sha256sum research/work-items/RE-008-proposer-selection-115/rust/lib.rs
cargo build --lib --offline --locked --manifest-path "$s/Cargo.toml"
rustc --edition 2024 "$r/compare.rs" -L dependency="$s/target/debug/deps" --extern node115_staking="$s/target/debug/libnode115_staking.rlib" -o work/staking-compare
work/staking-compare
