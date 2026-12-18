#!/bin/bash
set -eu
p=$(dirname "$0")
s="$p/../RE-001-node115-residual-spot-fields"
test ! -e "$1"
mkdir -p "$1/src"
cp "$s/Cargo.toml.in" "$1/Cargo.toml"
cp "$s/Cargo.lock" "$1/"
sed '/^type Map/,$d' "$s/src/main.rs" >"$1/src/main.rs"
cat "$p/entry.rs" >>"$1/src/main.rs"
export RUSTFLAGS=-Csave-temps
opts=(--offline --locked -j2 --manifest-path "$1/Cargo.toml")
cargo +1.95.0 test "${opts[@]}"
cargo +1.95.0 rustc "${opts[@]}" --release -- -Copt-level=3 -Ccodegen-units=3 -Cllvm-args=-import-instr-limit=100
