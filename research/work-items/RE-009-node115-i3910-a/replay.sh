#!/bin/bash
set -euo pipefail
p=research/work-items/RE-009-node115-i3910-a
d=work/i3910-a
rustc +1.95.0 -V
cargo +1.95.0 -V
python3 -V
c++ --version | sed -n 1p
readelf --version | sed -n 1p
python3 "$p/audit.py"
readelf -Wr artifacts/node/115/hl-node | grep -Ei '^0+(64e09e0|64e7378|64e7380|64e6f68|64e6f90|64e7390|64e6f80|64e6f70|64e6f78) '
mkdir -p "$d"
export CARGO_TARGET_DIR="$PWD/$d/target" CARGO_PROFILE_DEV_DEBUG=0
export LIBCLANG_PATH=/usr/lib/llvm-18/lib
# Only widen visibility of the in-memory receive entry in the scratch copy.
mkdir -p "$d/runtime"
ln -sfn "$PWD/src/node115-replay-completed-payload" "$d/node115-replay-completed-payload"
cp -R src/node-runtime/src "$d/runtime/"
sed -i 's/pub(super) fn receive_from/pub fn receive_from/' "$d/runtime/src/connections/checkpoint.rs"
sed "s|path = \"|path = \"$PWD/src/node-runtime/|g" src/node-runtime/Cargo.toml > "$d/runtime/Cargo.toml"
{
cat <<TOML
[package]
name = "checkpoint-receipt"
version = "0.1.0"
edition = "2024"
[workspace]
[lib]
path = "$PWD/$p/store.rs"
[dependencies]
node-runtime = { path = "runtime" }
rocksdb = "=0.21.0"
TOML
sed -n '/^\[patch.crates-io\]/,$p' src/hl-node/Cargo.toml | sed "s|path = \"|path = \"$PWD/src/hl-node/|g"
} > "$d/Cargo.toml"
cargo +1.95.0 test --offline -j2 --manifest-path "$d/Cargo.toml" --lib -- --nocapture --test-threads=1
