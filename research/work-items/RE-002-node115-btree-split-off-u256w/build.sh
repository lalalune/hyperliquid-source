#!/bin/bash
# Two identical ThinLTO builds at 16 codegen units into fresh directories OUT/a and OUT/b.
# Crates come from crates.io (or a warm cache) as pinned in Cargo.lock.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/btree-split-off-u256w}")
rustc +1.95.0 -Vv
for d in a b; do
    if [ -e "$out/$d" ]; then echo "$out/$d exists; pass a fresh OUT" >&2; exit 1; fi
    CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$out/$d cargo +1.95.0 rustc -p app --release --locked \
        --manifest-path "$p/Cargo.toml" -- -C save-temps --remap-path-prefix=$root=/src
done
