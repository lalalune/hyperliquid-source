#!/bin/bash
# build.sh DIR a|b    a: 7 codegen units, b: 6 codegen units. Nothing built here is run.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
dir=$PWD/$1
case $2 in a) units=7;; b) units=6;; *) exit 2;; esac
mkdir "$dir"
cp -r "$p"/{Cargo.toml,Cargo.lock,src} "$dir/"
cp "$p/ballast/$2.rs" "$dir/src/company.rs"
cd "$dir"
cargo +1.95.0 vendor --offline --locked z_vendor >vendor.log 2>&1
mkdir .cargo
printf '[source.crates-io]\nreplace-with = "v"\n[source.v]\ndirectory = "z_vendor"\n' >.cargo/config.toml
export RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps --remap-path-prefix=$dir=/home/ubuntu/hl/code_Mainnet"
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$units
cargo +1.95.0 build --release --offline --locked -j4 >build.log 2>&1
tail -1 build.log
