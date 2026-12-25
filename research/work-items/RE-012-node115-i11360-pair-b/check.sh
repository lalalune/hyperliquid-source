#!/usr/bin/env bash
# MIT. Run from the repository root with the local 1.95.0 toolchain.
set -euo pipefail
packet=research/work-items/RE-012-node115-i11360-pair-b
scratch="$PWD/work/i11360-pair-b"
mkdir -p "$scratch"
export TMPDIR="$scratch" CARGO_HOME="$scratch/cargo" CARGO_TARGET_DIR="$scratch/target"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
cargo +1.95.0 build --offline --locked -j1 --lib --quiet --manifest-path src/bincode-fork/Cargo.toml
rustc +1.95.0 --edition=2024 "$packet/probe.rs" -L "dependency=$CARGO_TARGET_DIR/debug/deps" \
  --extern "bincode_fork=$CARGO_TARGET_DIR/debug/libbincode_fork.rlib" -o "$scratch/probe"
python3 -B "$packet/verify.py" "$scratch/probe" "$@"
