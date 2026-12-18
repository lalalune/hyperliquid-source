#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
src=research/work-items/RE-012-node115-gossip-error-ownership/error.rs
echo "161971b3bd0f096553f62eee9d25a74daf63fcb84bcfdec2b8051f666d44aa15  $src" | sha256sum --check --quiet
tmp=$(mktemp -d "$PWD/work/error-debug.XXXXXXXX")
rustc +1.95.0 -Vv
cargo +1.95.0 build --locked --offline --release -j4 --target-dir "$PWD/work/link-deps" \
    --manifest-path research/work-items/RE-008-node115-consensus-links-drop-bytes/Cargo.toml
deps=$PWD/work/link-deps/release/deps
alloc=("$deps"/libtikv_jemallocator-*.rlib)
test "${#alloc[@]}" = 1
for mode in first second plain swapped; do
    out=$tmp/$mode
    mkdir "$out"
    # Replace both account wrappers and their Debug derives as a unit.
    sed -n '/^use std/,$p' "$src" | sed '/^pub enum NodeError/,$d' | sed '$d' |
        sed '/^pub struct BlockHash/,/^pub enum NodeIp/{
                 /^pub struct BlockHash/b
                 /^pub enum NodeIp/!d
                 i #[derive(Debug)]
             }
             s/BlockTcQcRound(Round),/BlockTcQcRound { qc_round: Round },/
             s/Hardfork(pub u64, pub Round);/Hardfork { version: u64, round: Round }/
             s/node_ip: Ipv4Addr/node_ip: NodeIp/' >"$out/probe.rs"
    if [[ $mode != plain ]]; then
        sed -i 's/RpcPeer(String)/RpcPeer(Text)/;s/RpcRequest(String)/RpcRequest(Text)/' "$out/probe.rs"
    fi
    if [[ $mode == swapped ]]; then
        sed -i 's/QcNoQuorum/TEMP/;s/TcNoQuorum/QcNoQuorum/;s/TEMP/TcNoQuorum/' "$out/probe.rs"
    fi
    cat "$here/driver.rs" >>"$out/probe.rs"
    cp "$here/accounts.rs" "$out/"
    (cd "$out" && rustc +1.95.0 --edition=2021 --crate-type=rlib -Copt-level=3 \
        -Coverflow-checks=yes --crate-name accounts accounts.rs -o libaccounts.rlib)
    (cd "$out" && rustc +1.95.0 --edition=2021 -Copt-level=3 -Ccodegen-units=16 \
        -Coverflow-checks=yes -Clto=thin -Cllvm-args=-threads=1 --crate-type=bin \
        -Csave-temps --emit=link --crate-name=probe -Crelocation-model=pie \
        -Ldependency="$deps" --extern="tikv_jemallocator=$alloc" --extern accounts=libaccounts.rlib --cap-lints allow probe.rs)
done
python3 -B "$here/census.py" "$tmp" "$@"
