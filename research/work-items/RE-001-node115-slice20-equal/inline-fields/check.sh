#!/bin/bash
set -eu
p=$(dirname "$0")
python3 -V
readelf --version | head -1
rustc -Vv
python3 "$p/replay.py"
cd src/node115-slice20-equal
sha256sum inline_fields.rs
cargo test --locked --offline --quiet
cargo test --release --locked --offline --quiet
cargo clippy --locked --offline --quiet --all-targets -- -D warnings
echo 'clippy PASS'
