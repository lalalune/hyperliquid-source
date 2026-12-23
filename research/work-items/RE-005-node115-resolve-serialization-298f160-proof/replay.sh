#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
d=work/resolve-298f160
mkdir -p "$d/src"
cp "$p/deps.lock" "$d/Cargo.lock"
cp "$p/deps.toml" "$d/Cargo.toml"
touch "$d/src/lib.rs"
cargo +1.95.0 build --lib --offline --locked --release -j2 --manifest-path "$d/Cargo.toml" --target-dir "$d/target"
deps="$d/target/release/deps"
rlp=("$deps"/liballoy_rlp-*.rlib)
prim=("$deps"/liballoy_primitives-*.rlib)
test "${#rlp[@]}:${#prim[@]}" = 1:1
rustc +1.95.0 -Vv
rustc +1.95.0 --edition=2021 --crate-type lib -Copt-level=3 -Coverflow-checks=yes -L dependency="$deps" --extern alloy_rlp="${rlp[0]}" --extern alloy_primitives="${prim[0]}" --emit=obj -o "$d/read.o" "$p/reader.rs"
python3 "$p/verify.py" "$d/read.o"
