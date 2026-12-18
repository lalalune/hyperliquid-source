#!/usr/bin/env bash
set -eu
p=research/work-items/RE-012-i3911-delay-table
for d in work/table-a work/table-b; do
    export CARGO_TARGET_DIR="$PWD/$d"
    cargo +1.95.0 rustc --bin report-rows -j 4 --offline --locked --release \
        --manifest-path "$p/Cargo.toml" -- -C link-arg=-Wl,--emit-relocs
done
cargo +1.95.0 test --lib -j 4 --offline --locked --release --manifest-path "$p/Cargo.toml"
