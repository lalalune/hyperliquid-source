#!/bin/bash
set -eu
p=$(dirname "$0")
d=$(mktemp -d "$PWD/work/pl-proof.XXXXXX")
mkdir "$d/src"
touch "$d/src/lib.rs"
cp "$p"/Cargo.{lock,toml} "$d/"
rustc +1.95.0 -V
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$d/target" RUSTFLAGS=-Csave-temps \
 cargo +1.95.0 build --quiet --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$d/Cargo.toml"
python3 -B "$p/verify.py" "$d/target/x86_64-unknown-linux-gnu/release/deps"
