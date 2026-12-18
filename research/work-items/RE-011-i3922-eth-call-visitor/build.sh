#!/bin/bash
set -euo pipefail
p=research/work-items/RE-011-i3922-evm-rpc-server-macro
dir=$PWD/$1
mkdir "$dir"
cp -r "$p"/{Cargo.toml,Cargo.lock,src} "$dir/"
cd "$dir"
if [[ ${2:-} != baseline ]]; then
sed -i 's/{ Server(n).into_rpc() }/{ black_box(pop_hash as fn(\&mut std::collections::btree_map::IntoIter<u64,B256>)->Option<(u64,B256)>); Server(n).into_rpc() }/' src/lib.rs
cat >>src/lib.rs <<'RS'
#[inline(never)]
fn pop_hash(i: &mut std::collections::btree_map::IntoIter<u64, B256>) -> Option<(u64,B256)> {
    i.next()
}
RS
fi
cargo +1.95.0 vendor --offline --locked z_vendor >vendor.log 2>&1
mkdir .cargo
printf '[source.crates-io]\nreplace-with = "v"\n[source.v]\ndirectory = "z_vendor"\n' >.cargo/config.toml
export RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps --remap-path-prefix=$dir=/home/ubuntu/hl/code_Mainnet"
cargo +1.95.0 build --release --offline --locked -j4 >build.log 2>&1
tail -1 build.log
