#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-002-node115-revm-bytecode-default
packet=$(cd "$(dirname "$0")" && pwd)
export CARGO_TARGET_DIR=$(cd "$1/target" && pwd)
mkdir "$1/uses-opt"
export base=$(cd "$1/uses-opt" && pwd)
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
export RAYON_NUM_THREADS=1 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
export RUSTFLAGS="--remap-path-prefix=$PWD=/src"
cargo +1.95.0 rustc --config "profile.release.package.uses.opt-level=2" --manifest-path "$p/Cargo.toml" --locked --release --offline -j1 \
    --  -Clinker="$packet/collect.sh"
nm -CS "$base"/obj/*.uses-*.o |grep -E 'OnceLock|Once::call_once_force|ArcInner'
sha256sum "$base"/obj/*.uses-*.o
