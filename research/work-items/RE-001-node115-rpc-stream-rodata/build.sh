#!/bin/bash
set -euo pipefail
p=research/work-items/RE-011-i3922-evm-rpc-server-macro
out=$(realpath -m "$1")
mkdir -p "$out/rpc/x86_64-unknown-linux-gnu"
dir=$out/source
mkdir "$dir"
cp -r "$p/Cargo.toml" "$p/Cargo.lock" "$p/src" "$dir/"
cd "$dir"
cargo +1.95.0 vendor --offline --locked z_vendor >vendor.log 2>&1
mkdir .cargo
printf '[source.crates-io]\nreplace-with = "v"\n[source.v]\ndirectory = "z_vendor"\n' > .cargo/config.toml
RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps --remap-path-prefix=$dir=/home/ubuntu/hl/code_Mainnet" cargo +1.95.0 build --release --offline --locked -j2 >build.log 2>&1
ln -s "$dir/target/release" "$out/rpc/x86_64-unknown-linux-gnu/release"
