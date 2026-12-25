#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-002-node115-revm-bytecode-default
packet=$(cd "$(dirname "$0")" && pwd)
mkdir "$1"
export base=$(cd "$1" && pwd)
export CARGO_TARGET_DIR="$base/target" CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
export RAYON_NUM_THREADS=1 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
export RUSTFLAGS="--remap-path-prefix=$PWD=/src"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
cargo +1.95.0 rustc --manifest-path "$p/Cargo.toml" --locked --release --offline -j1 \
    -- -Clinker="$packet/collect.sh"
bin="$CARGO_TARGET_DIR/release/revm_bytecode_default_probe"
sha256sum "$bin"
nm -CS "$bin"|grep -E 'Bytecode::default_ref::DEFAULT|0000000000000217 .*call_once_force'
du -sh "$base"
