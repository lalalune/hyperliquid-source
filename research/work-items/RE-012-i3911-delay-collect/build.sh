#!/usr/bin/env bash
set -eu
p=research/work-items/RE-012-i3911-delay-collect
for d in work/collect-a work/collect-b; do
    export CARGO_TARGET_DIR="$PWD/$d"
    cargo +1.95.0 rustc --bin report-rows -j 4 --offline --locked --release \
        --manifest-path "$p/Cargo.toml" -- -C link-arg=-Wl,--emit-relocs
done
cargo +1.95.0 test --lib -j 4 --offline --locked --release --manifest-path "$p/Cargo.toml"
