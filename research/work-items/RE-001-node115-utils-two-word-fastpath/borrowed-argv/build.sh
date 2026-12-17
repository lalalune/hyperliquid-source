#!/bin/bash
set -eu
q=$(dirname "$0")
p=research/work-items/RE-002-node115-rust-vendor-wave5-census/w5_cli_chrono_rayon_rdb
for d in work/audit-borrow-{1,2}; do
    mkdir -p "$d/src"
    sed '/^chrono = /,/^\[profile.release\]/{ /^\[profile.release\]/!d; }' "$p/Cargo.toml" > "$d/Cargo.toml"
    cp research/work-items/RE-002-node115-clap-alloc-roles-link/clap.lock "$d/Cargo.lock"
    sed "s/(std::env::args_os())/(\&mut std::env::args_os())/" "$q/../argv-parser/probe.rs" > "$d/src/main.rs"
    RUSTFLAGS="-C save-temps" cargo +1.95.0 build --offline --locked --release --manifest-path "$d/Cargo.toml" --target-dir "$d/target"
done
