#!/bin/bash
# build.sh DIR    the RE-011-i3922-cache-db-commit-basic build, variant b, plus the rust-src remap. Nothing built here is run.
set -euo pipefail
p=$(cd "$(dirname "$0")/../RE-011-i3922-cache-db-commit-basic" && pwd)
dir=$PWD/$1
features=(--features commit)
mkdir "$dir"
cp -r "$p"/{Cargo.toml,Cargo.lock,src,evmdb} "$dir/"
cp "$p/ballast/b.rs" "$dir/src/company.rs"
cd "$dir"
cargo +1.95.0 vendor --offline --locked z_vendor >vendor.log 2>&1
mkdir .cargo
printf '[source.crates-io]\nreplace-with = "v"\n[source.v]\ndirectory = "z_vendor"\n' >.cargo/config.toml
# With rust-src installed, rustc names std sources by the toolchain path; #115 has the /rustc/<commit> form.
src=$(rustc +1.95.0 --print sysroot)/lib/rustlib/src/rust
# The account store is only declared, so the final link leaves its symbols open.
export RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all --remap-path-prefix=$dir=/home/ubuntu/hl/code_Mainnet --remap-path-prefix=$src=/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860"
cargo +1.95.0 build --release --offline --locked -j4 "${features[@]}" >build.log 2>&1
tail -1 build.log
