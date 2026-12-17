#!/bin/bash
# MIT. Run at repository root. Never execute the probe.
set -eu
q=$(dirname "$0")
mkdir -p work
src=$(mktemp -d work/exec-source.XXXXXXXX)
cp "$q"/../cstring-adapters/Cargo.{toml,lock} "$q/main.rs" "$src/"
for d in work/audit-exec-{a,b}; do
    cargo +1.95.0 rustc --manifest-path "$src/Cargo.toml" --offline --locked \
        --release -j4 --target-dir "$d" -- -Csave-temps
done
