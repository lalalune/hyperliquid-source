#!/usr/bin/env bash
set -eu
packet=$(cd "$(dirname "$0")" && pwd)
out=$1
mkdir "$out"
cp -R research/work-items/RE-011-node115-evm-reth115-json-22eb100/harness "$out/src"
cd "$out/src"
sed -i '/^#\[derive(Serialize)\]$/d' rethp/src/lib.rs
cat "$packet/sealed.rs" >>rethp/src/lib.rs
if [[ ${2:-} != array-hash ]]; then
    sed -i 's/pub hash: \[u8; 32\]/pub hash: BlockHash/;s/header(self.header), hash }/header(self.header), hash: BlockHash(hash) }/' rethp/src/lib.rs
    cat "$packet/hex.rs" >>rethp/src/lib.rs
fi
if [[ ${2:-} != derived-clone ]]; then
    sed -i 's/derive(Clone, Serialize)/derive(Serialize)/' hlevm/src/lib.rs
    cat "$packet/clone.rs" >>hlevm/src/lib.rs
fi
cd - >/dev/null
v=$PWD/src/node-runtime/vendor
export RUSTFLAGS="--remap-path-prefix=$v/serde_json-1.0.154=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
cargo +1.95.0 --config 'source.crates-io.replace-with="vendored"' \
    --config "source.vendored.directory=\"$v\"" rustc --release --offline --locked -j5 \
    --manifest-path "$out/src/Cargo.toml" --target-dir "$out/target" -- -Csave-temps -Ccodegen-units=16
