#!/bin/bash
set -euxo pipefail
p=research/work-items/RE-005-node115-part-serialization-24-proof
s=src/node115-u64-reader-state
mkdir -p work/s24
rustc +1.95.0 -Vv
cargo +1.95.0 test --release --locked --offline -j2 --manifest-path "$s/Cargo.toml" --target-dir work/s24/target
rustc +1.95.0 --edition=2024 -O --crate-type=rlib --crate-name=node115_u64_reader_state "$s/lib.rs" -o work/s24/libreader.rlib
rustc +1.95.0 --edition=2024 -O "$p/compare.rs" --extern node115_u64_reader_state=work/s24/libreader.rlib -o work/s24/compare
python3 "$p/verify.py"
