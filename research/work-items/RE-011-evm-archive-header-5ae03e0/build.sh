#!/usr/bin/env bash
set -eu
packet=$(cd "$(dirname "$0")" && pwd)
items=research/work-items
mkdir "$1"
cp -R "$items/RE-011-node115-evm-reth115-json-22eb100/harness" "$1/src"
src=$1/src
main=$src/src/main.rs
sed -i '/^pub struct U256/,$d' "$src/prims/src/lib.rs"
cat "$packet/difficulty.rs" >> "$src/prims/src/lib.rs"
sed -i 's/serde_json::to_vec_pretty(m).unwrap()/let mut v=Vec::new(); serde_json::to_writer_pretty(Buf(\&mut v),m).unwrap();v/;s/pub rb: Vec<evm::Reth115Block>/pub hash: Hex<32>, pub data: Data, pub other: Option<Hex<32>>, pub rb: Vec<Header>/' "$main"
cat "$items/RE-011-evm-pretty-transfer-5af7500/writer.rs" "$packet/header.rs" >> "$main"
if [[ ${2:-} == renamed ]]; then
    sed -i '/pub slot_number: Option<u64>/i\    #[serde(rename = "slotNumbeX")]' "$main"
fi
v=$PWD/src/node-runtime/vendor
export RUSTFLAGS="--remap-path-prefix=$v/serde_json-1.0.154=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
cargo +1.95.0 --config 'source.crates-io.replace-with="vendored"' \
    --config "source.vendored.directory=\"$v\"" rustc --release --offline --locked -j5 \
    --manifest-path "$src/Cargo.toml" --target-dir "$1/target" -- -Csave-temps -Ccodegen-units=2
