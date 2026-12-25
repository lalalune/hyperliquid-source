#!/bin/bash
# build.sh DIR   The build.sh of RE-011-i3922-cache-db-commit-basic, variant b, plus one flag: std sources are
# named /rustc/<commit>/... as in the published sysroot, not the local rust-src path. Nothing built here is run.
set -euo pipefail
p=$(cd "$(dirname "$0")/../RE-011-i3922-cache-db-commit-basic" && pwd)
sysroot=$(rustc +1.95.0 --print sysroot)
commit=$(rustc +1.95.0 -vV | sed -n "s/^commit-hash: //p")
dir=$PWD/$1
features=(--features commit)
mkdir "$dir"
cp -r "$p"/{Cargo.toml,Cargo.lock,src,evmdb} "$dir/"
cp "$p/ballast/b.rs" "$dir/src/company.rs"
cd "$dir"
cargo +1.95.0 vendor --offline --locked z_vendor >vendor.log 2>&1
mkdir .cargo
printf '[source.crates-io]\nreplace-with = "v"\n[source.v]\ndirectory = "z_vendor"\n' >.cargo/config.toml
# The account store is only declared, so the final link leaves its symbols open.
export RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all --remap-path-prefix=$dir=/home/ubuntu/hl/code_Mainnet --remap-path-prefix=$sysroot/lib/rustlib/src/rust=/rustc/$commit"
cargo +1.95.0 build --release --offline --locked -j4 "${features[@]}" >build.log 2>&1
tail -1 build.log
