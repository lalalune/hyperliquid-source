#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(cd "$1" && pwd)
dir=$out/ctx/research/work-items/RE-002-node115-deps-wave-alloy-serde
# Only the test build uses the system allocator.
sed -e '/^#\[global_allocator\]/i #[cfg(not(test))]' -e '/^mod rpc {/r '"$here/${2:-slot}.rs" -e '/^mod rpc {/r '"$here/guards.rs" \
    <(cat research/work-items/RE-002-node115-deps-wave-alloy-serde/src/lib.rs "$here/readers.rs") > "$dir/src/lib.rs"
CARGO_HOME="$out/empty" cargo +1.95.0 test --quiet --offline --locked --lib --features json-str \
    -j4 --manifest-path "$dir/Cargo.toml" --target-dir "$out/tests" -- checks::
