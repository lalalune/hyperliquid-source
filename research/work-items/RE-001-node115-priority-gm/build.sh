#!/usr/bin/env bash
set -euo pipefail
# Use the locked RE-009 workspace in a scratch directory at the same depth.
packet=$(dirname "$0")
base=research/work-items/RE-009-node115-abci-multisig-signers-json/probe
[[ $1 =~ ^[a-zA-Z0-9_-]+$ ]]
out=work/$1
p=$out/input/probe
mkdir -p "$p"/{app,sig}/src
cp "$base"/Cargo.{toml,lock} "$p/"
cp "$base/app/Cargo.toml" "$p/app/"
cp "$base/sig/Cargo.toml" "$p/sig/"
cp "$packet/main.rs" "$p/app/src/"
cp "$packet/lib.rs" "$p/sig/src/"
export CARGO_TARGET_DIR="$out/target" CARGO_BUILD_JOBS=3
RUSTFLAGS=-Csave-temps cargo +1.95.0 build --offline --locked --release --manifest-path "$p/Cargo.toml"
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml" -p sig --lib
