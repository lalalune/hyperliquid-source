#!/usr/bin/env bash
# Run at repo root with a fresh work subdirectory name.
set -eu
manifest=research/work-items/RE-002-i3929-h2-tracing-log-census/harness/Cargo.toml
out="work/$1"
cargo +1.95.0 rustc --offline --locked --release -j4 --manifest-path "$manifest" \
    --target-dir "$out" -p http@0.2.12 --lib -- -Cembed-bitcode=yes
deps="$out/release/deps"
lib=("$deps"/libhttp-*.rlib)
[[ ${#lib[@]} == 1 ]]
rustc +1.95.0 --edition 2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin \
    -Csave-temps -L dependency="$deps" --extern http="${lib[0]}" \
    "$(dirname "$0")/http_probe.rs" -o "$out/probe"
rustc +1.95.0 -Copt-level=3 -Clto=thin -Csave-temps \
    "$(dirname "$0")/fork_probe.rs" -o "$out/forks"
