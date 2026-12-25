#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
s=src/node115-abci
python3 "$p/trace.py" | diff -u "$p/target.log" -
cargo build --offline --locked --manifest-path "$s/Cargo.toml"
mkdir -p work
out=$(mktemp -d work/split.XXXXXX)
rustc --edition=2024 -O "$p/differential.rs" -L dependency="$s/target/debug/deps" \
    --extern node115_abci="$s/target/debug/libnode115_abci.rlib" -o "$out/check"
"$out/check"
