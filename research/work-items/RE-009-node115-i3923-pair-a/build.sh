#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Reuse the stock Pc Rust workspace and its vendored dependency paths.
set -euo pipefail
cd "$(dirname "$0")/../../.."
stock=research/work-items/RE-009-node115-abci-pc-stock-rmp
w="$PWD/work/i3923-pair-a"
mkdir -p "$w"
export TMPDIR="$w" CARGO_HOME="$w/cargo-home" CARGO_NET_OFFLINE=true
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
export RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD=/src"
(cd "$stock" && sha256sum --quiet -c MANIFEST.sha256)
echo 'ff514bfd211e4cf9c7341fbface3735ceca4b7e46de9ff6df7ff92064d8eef83  src/node-runtime/vendor/rmp-serde-1.3.0/src/encode.rs' | sha256sum -c
rustc +1.95.0 -vV
cargo +1.95.0 -V
for run in a b; do
    mkdir "$w/$run"
    cargo +1.95.0 build --offline --locked --release -j1 --manifest-path "$stock/Cargo.toml" \
        --target-dir "$w/$run" > "$w/$run.log" 2>&1 || { tail -30 "$w/$run.log" >&2; exit 1; }
    echo "clean build $run passed"
done
