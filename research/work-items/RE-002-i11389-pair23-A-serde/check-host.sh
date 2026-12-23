#!/bin/bash
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
out=$1
cargo +1.95.0 build --offline --locked -j1 --manifest-path research/work-items/RE-001-i11389-w11n3-value-visitor/harness/Cargo.toml \
    --config 'source.crates-io.replace-with="local"' --config 'source.local.directory="src/node-runtime/vendor"' --target-dir "$out"
deps="$out/debug/deps"
one(){ test "$#" = 1 && test -f "$1" && printf '%s' "$1"; }
rustc +1.95.0 --edition=2021 -L dependency="$deps" --extern serde="$(one "$deps"/libserde-*.rlib)" \
    --extern rmp_serde="$(one "$deps"/librmp_serde-*.rlib)" --out-dir "$out" "$p/unsigned.rs"
"$out/unsigned"
