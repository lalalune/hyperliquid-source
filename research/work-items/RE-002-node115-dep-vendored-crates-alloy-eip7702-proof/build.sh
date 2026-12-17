#!/usr/bin/env bash
# Run from repo root after fetching the two pinned archives.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
scratch=$(mktemp -d "$PWD/work/7702/build.XXXXXX")
cd "$scratch"
echo '2919c5a56a1007492da313e7a3b6d45ef5edc5d33416fdec63c0d7a2702a0d20  ../0.6.3.crate' | sha256sum -c -
tar xf ../0.6.3.crate
export CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
export CARGO_PROFILE_RELEASE_LTO=thin
export CARGO_TARGET_DIR="$scratch/target"
cargo +1.95.0 rustc --locked --release -j2 --lib \
    --manifest-path alloy-eip7702-0.6.3/Cargo.toml -- --emit=obj
deps=target/release/deps
rustc +1.95.0 --edition=2021 -O -C overflow-checks=yes -C lto=thin -C save-temps \
    -L dependency=$deps --extern alloy_eip7702="$(echo $deps/liballoy_eip7702-*.rlib)" \
    --extern alloy_rlp="$(echo $deps/liballoy_rlp-*.rlib)" "$packet/probe.rs"
python3 "$packet/replay.py" probe.alloy_eip7702-*.o
