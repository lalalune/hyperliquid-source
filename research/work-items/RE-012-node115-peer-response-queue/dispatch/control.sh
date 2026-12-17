set -euo pipefail
src=src/node115-peer-queue
out=$(mktemp -d work/dispatch.XXXXXX)
# Build only the borrowed adapter with a deliberate predicate error.
cp "$src/selection.rs" "$out/"
{
    echo 'pub mod selection;'
    echo 'use std::collections::VecDeque;'
    sed -n '/^pub fn append_rows(/,/^\/\/\/ Append selected/{ /^\/\/\/ Append selected/!p; }' "$src/lib.rs" |
        sed 's/if source_len == 0 {/if keys.is_empty() {/'
} >"$out/lib.rs"
grep -q 'if keys.is_empty()' "$out/lib.rs"
rustc +1.95.0 --edition=2021 --crate-type=lib --crate-name node115_peer_queue \
    -A unused_variables "$out/lib.rs" --out-dir "$out"
rustc +1.95.0 --edition=2021 --test "$src/tests/dispatch.rs" \
    --extern node115_peer_queue="$out/libnode115_peer_queue.rlib" -o "$out/test"
if "$out/test" --test-threads=1 >"$out/log" 2>&1; then exit 1; fi
grep -F 'empty_input_and_empty_selection_take_different_paths ... FAILED' "$out/log"
grep -F 'left: None' "$out/log"
grep -F 'right: Some(0)' "$out/log"
grep -F '1 passed; 1 failed' "$out/log"
