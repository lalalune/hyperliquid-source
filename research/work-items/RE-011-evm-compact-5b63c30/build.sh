#!/usr/bin/env bash
set -eu
here=$(cd "$(dirname "$0")" && pwd)
packet=research/work-items/RE-011-evm-archive-header-5ae03e0
items=research/work-items
mkdir "$1"
cp -R "$items/RE-011-node115-evm-reth115-json-22eb100/harness" "$1/src"
src=$1/src
main=$src/src/main.rs
sed -i '/^pub struct U256/,$d' "$src/prims/src/lib.rs"
cat "$packet/difficulty.rs" >> "$src/prims/src/lib.rs"
sed -i 's/serde_json::to_vec_pretty(m).unwrap()/let mut v=Vec::new(); serde_json::to_writer(Buf(\&mut v),m).unwrap();v/;s/pub rb: Vec<evm::Reth115Block>/pub hash: Hex<32>, pub data: Data, pub other: Option<Hex<32>>, pub rb: Vec<SealedHeader>, pub body: Vec<BlockBody>/' "$main"
cat "$items/RE-011-evm-pretty-transfer-5af7500/writer.rs" "$packet/header.rs" "$here/block.rs" >> "$main"
# Adapt the MIT wire reader declarations to the outgoing JSON direction.
input="$items/RE-011-alt-evm-decoders/harness/l/src/lib.rs"
sed -n '/^pub struct AccessListItem /,/^pub struct Withdrawals(/p; /^pub struct TxLegacyWire /,/^pub enum TransactionWire /p' "$input" |
    sed '1i #[derive(Serialize)] #[serde(rename_all = "camelCase")]
        /^pub struct TxLegacyWire /i #[derive(Serialize)] #[serde(rename_all = "camelCase")]
        s/derive(De/derive(Serialize/g
        s/quantity::opt/optional/g
        /: u128/s/"quantity"/"wide"/g' >> "$main"
if [[ ${2:-} == vec ]]; then
    sed -i "s/let mut v=Vec::new(); serde_json::to_writer(.*unwrap();v/serde_json::to_vec(m).unwrap()/" "$main"
fi
if [[ ${2:-} == renamed ]]; then
    sed -i '/pub slot_number: Option<u64>/i\    #[serde(rename = "slotNumbeX")]
        s/"hash"/"Hash"/
        /pub ommers: Vec<Header>/i\    #[serde(rename = "uncles")]
        /pub signature: Signature/i\    #[serde(rename = "signaturX")]' "$main"
fi
v=$PWD/src/node-runtime/vendor
export RUSTFLAGS="--remap-path-prefix=$v/serde_json-1.0.154=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
cargo +1.95.0 --config 'source.crates-io.replace-with="vendored"' \
    --config "source.vendored.directory=\"$v\"" rustc --release --offline --locked -j2 \
    --manifest-path "$src/Cargo.toml" --target-dir "$1/target" -- -Csave-temps -Ccodegen-units=2
