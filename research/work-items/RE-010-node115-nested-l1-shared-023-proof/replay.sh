#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
d=$(mktemp -d work/second023.XXXXXX)
trap 'rm -rf "$d"' EXIT
rustc +1.95.0 -V
cargo +1.95.0 build -q --locked --offline -j2 --manifest-path src/node115-token-id/Cargo.toml --target-dir "$d"
deps="$d/debug/deps"
adapter=("$deps"/libnode115_token_id_permutation_adapter-*.rlib)
rustc +1.95.0 --edition=2021 "$p/second.rs" -L dependency="$deps" \
    --extern permutation="${adapter[0]}" --extern node115_token_id="$d/debug/libnode115_token_id.rlib" -o "$d/second"
"$d/second" > "$d/results"
python3 -B "$p/check.py" "$d/results"
