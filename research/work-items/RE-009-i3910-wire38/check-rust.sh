#!/usr/bin/env bash
# Run at repository root. The scratch directory must be dedicated to this check.
set -euo pipefail
dest=${1:?private output directory}
p=$(dirname "$0")
h=src/node115-db/archive-block
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
cargo +1.95.0 build --offline --locked --lib -j1 --manifest-path "$h/Cargo.toml" --target-dir "$dest/rlib"
deps=$dest/rlib/debug/deps
mkdir -p "$dest/test"
cp "$h"/{lib,transaction,wire}.rs "$dest/test/"
cat "$h/checked.rs" "$p/controls.rs" >"$dest/test/checked.rs"
args=()
for k in alloy_consensus alloy_eips alloy_primitives alloy_rlp alloy_serde node115_base once_cell rmp_serde serde; do
    files=("$deps"/lib"$k"-*.rlib)
    if test "$k" = serde; then
        files=()
        for meta in "$deps"/../.fingerprint/serde-*/lib-serde.json; do
            if python3 -B -c 'import json,sys; sys.exit("derive" not in json.load(open(sys.argv[1]))["features"])' "$meta"; then
                dir=${meta%/*}
                files+=("$deps/lib${dir##*/}.rlib")
            fi
        done
    fi
    test "${#files[@]}" = 1 && test -e "${files[0]}" || { echo "expected unique rlib for $k"; exit 1; }
    args+=(--extern "$k=${files[0]}")
done
rustc +1.95.0 --edition=2024 -L "dependency=$deps" "${args[@]}" --test "$dest/test/lib.rs" -o "$dest/controls"
"$dest/controls" --test-threads=1

