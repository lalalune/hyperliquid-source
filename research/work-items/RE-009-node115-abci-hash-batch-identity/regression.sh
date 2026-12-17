#!/usr/bin/env bash
set -euo pipefail
base=043140db1f03cf49f10d462436a5f385ad28abb3
export CARGO_BUILD_JOBS=3 CARGO_NET_OFFLINE=true
mkdir -p work/abci-close
temp=$(mktemp -d "$PWD/work/abci-close/regression.XXXXXXXX")
mapfile -t paths < <(git show "$base":src/node115-abci/Cargo.lock |
    sed -n 's/^name = "\(node115-[^"]*\)"/src\/\1/p' |
    while read -r path; do if [ -d "$path" ]; then echo "$path"; fi; done)
git archive "$base" -- "${paths[@]}" | tar -x -C "$temp"
cp src/node115-abci/tests/root_node.rs "$temp/src/node115-abci/tests/"
test_row() {
    cargo +1.95.0 test --offline --locked --manifest-path "$1/src/node115-abci/Cargo.toml" \
        --target-dir "$temp/build-$2" --test root_node recursive_row_matches_both_node115_drop_loops -- --exact
}
if test_row "$temp" base 2>&1 | tee "$temp/base.log"; then
    echo "Expected the unpinned Rust layout to fail on the base" >&2
    exit 1
fi
grep -Eq 'left: (40|0)$' "$temp/base.log"
grep -Fq 'test result: FAILED. 0 passed; 1 failed' "$temp/base.log"
test_row "$PWD" fixed | tee "$temp/fixed.log"
grep -Fq 'test result: ok. 1 passed; 0 failed' "$temp/fixed.log"
