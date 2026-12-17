#!/usr/bin/env bash
# From the repository root. Link for static inspection only.
set -euo pipefail
p=research/work-items/RE-012-i3911-b-write-sampling
mkdir -p work
out=$(mktemp -d "$PWD/work/write-sampling.XXXXXX")
export CARGO_HOME="$out/cargo-home"
for pass in a b; do
    CARGO_TARGET_DIR="$out/$pass" cargo +1.95.0 rustc --offline --locked --release \
        --manifest-path "$p/Cargo.toml" -- -Clink-arg=-Wl,--emit-relocs
    python3 -B "$p/verify.py" "$out/$pass/release/write-sampling"
done
cmp "$out"/{a,b}/release/write-sampling
