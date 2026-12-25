#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -eu
p=research/work-items/RE-009-node115-abci-pc-stock-rmp
w=work/i3919-pair-a
mkdir -p "$w"
export CARGO_HOME="$PWD/$w/cargo-home" TMPDIR="$PWD/$w"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
export RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD=/src"
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
rustc +1.95.0 -vV
cargo +1.95.0 -V
for run in a b; do
    test ! -e "$w/$run"
    cargo +1.95.0 build --offline --locked --release -j1 --manifest-path "$p/Cargo.toml" \
        --target-dir "$w/$run" >"$w/$run.log" 2>&1
    echo "$run build passed"
done
