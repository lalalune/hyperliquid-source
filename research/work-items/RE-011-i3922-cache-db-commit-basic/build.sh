#!/bin/bash
# build.sh DIR a|b    a: basic, b: commit. Nothing built here is run.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
dir=$PWD/$1
case $2 in a) features=();; b) features=(--features commit);; *) exit 2;; esac
mkdir "$dir"
cp -r "$p"/{Cargo.toml,Cargo.lock,src,evmdb} "$dir/"
cp "$p/ballast/$2.rs" "$dir/src/company.rs"
cd "$dir"
cargo +1.95.0 vendor --offline --locked z_vendor >vendor.log 2>&1
mkdir .cargo
printf '[source.crates-io]\nreplace-with = "v"\n[source.v]\ndirectory = "z_vendor"\n' >.cargo/config.toml
# The account store is only declared, so the final link leaves its symbols open.
export RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all --remap-path-prefix=$dir=/home/ubuntu/hl/code_Mainnet"
cargo +1.95.0 build --release --offline --locked -j4 "${features[@]}" >build.log 2>&1
tail -1 build.log
