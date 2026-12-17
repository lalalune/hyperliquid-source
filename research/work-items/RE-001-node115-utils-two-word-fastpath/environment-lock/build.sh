#!/bin/bash
# MIT. Run at repository root.
set -eu
q=$(dirname "$0")
for dir in work/audit-env-{a,b}; do
    cargo +1.95.0 rustc --manifest-path "$q/../cstring-adapters/Cargo.toml" \
        --offline --locked --release -j4 --target-dir "$dir" -- -Csave-temps
done
