#!/bin/bash
set -eu
packet=$(dirname "$0")
test ! -e "$1"
mkdir "$1"
cp "$packet/Cargo.toml.in" "$1/Cargo.toml"
cp "$packet/Cargo.lock" "$1/"
cp -R "$packet/src" "$1/"
export RUSTFLAGS=-Csave-temps
opts=(--offline --locked -j2 --manifest-path "$1/Cargo.toml")
cargo +1.95.0 test "${opts[@]}"
cargo +1.95.0 rustc "${opts[@]}" --release -- -Copt-level=3 -Ccodegen-units=3 -Cllvm-args=-import-instr-limit=100
