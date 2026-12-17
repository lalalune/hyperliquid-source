#!/usr/bin/env bash
set -eu -o pipefail
base=043140db1f03cf49f10d462436a5f385ad28abb3
export CARGO_BUILD_JOBS=3 CARGO_NET_OFFLINE=true
d=$PWD/work/abci-identity
mkdir -p "$d"
original=$(mktemp -d "$d/base.XXXXXXXX")
paths=$(git show "$base":src/node115-abci/Cargo.lock | sed -n 's/^name = "\(node115-[^"]*\)"/src\/\1/p' | while read -r dir; do if test -d "$dir"; then echo "$dir"; fi; done)
git archive "$base" -- $paths | tar -x -C "$original"
cp src/node115-abci/tests/root_history_order.rs "$original/src/node115-abci/tests/"
if cargo test --offline --locked --manifest-path "$original/src/node115-abci/Cargo.toml" \
    --test root_history_order 2>&1 | tee "$original/baseline.log"; then
    echo "Expected the original history regression to fail" >&2
    exit 1
fi
grep -Fq 'assertion failed: !engine.local_raw_history.contains_key(&HEIGHT)' "$original/baseline.log"
grep -Fq 'test result: FAILED. 2 passed; 1 failed' "$original/baseline.log"
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test root_history_order
