#!/usr/bin/env bash
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
out=$(realpath -m "${1:?fresh output directory}")
mkdir "$out"
rustc +1.95.0 -Vv
RUSTFLAGS="-C symbol-mangling-version=v0" cargo +1.95.0 rustc --offline --locked --lib --release \
    --manifest-path "$packet/Cargo.toml" --target-dir "$out" -j 4 -- -C codegen-units=1 --emit=obj
