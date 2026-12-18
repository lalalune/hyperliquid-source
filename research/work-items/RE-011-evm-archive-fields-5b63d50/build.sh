#!/usr/bin/env bash
# RE-011 #3918. Retain explicit header and body calls in the same pretty writer.
set -eu
items=research/work-items
prior=$items/RE-011-evm-pretty-4212780
mkdir "$1"
cp -R "$items/RE-011-node115-evm-reth115-json-22eb100/harness" "$1/src"
src=$1/src
sed -i 's/derive(Clone, Serialize)/derive(Serialize)/' "$src/hlevm/src/lib.rs"
cat "$prior/clone.rs" >> "$src/hlevm/src/lib.rs"
sed -i '/^#\[derive(Serialize)\]$/d;s/pub hash: \[u8; 32\]/pub hash: BlockHash/;s/header(self.header), hash }/header(self.header), hash: BlockHash(hash) }/' "$src/rethp/src/lib.rs"
sed 's/inline(never)/inline(always)/' "$prior/sealed.rs" >> "$src/rethp/src/lib.rs"
cat "$prior/hex.rs" >> "$src/rethp/src/lib.rs"
sed -i 's/serde_json::to_vec_pretty(m).unwrap()/let mut v=Vec::new(); serde_json::to_writer_pretty(Buf(\&mut v),m).unwrap();v/' "$src/src/main.rs"
cat "$items/RE-011-evm-pretty-transfer-5af7500/writer.rs" >> "$src/src/main.rs"
if [[ ${2:-} == renamed ]]; then
    sed -i 's/"hash"/"Hash"/;s/"ommers"/"uncles"/' "$src/rethp/src/lib.rs"
fi
v=$PWD/src/node-runtime/vendor
export RUSTFLAGS="--remap-path-prefix=$v/serde_json-1.0.154=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
cargo +1.95.0 --config 'source.crates-io.replace-with="vendored"' \
    --config "source.vendored.directory=\"$v\"" rustc --release --offline --locked -j5 \
    --manifest-path "$src/Cargo.toml" --target-dir "$1/target" -- -Csave-temps -Ccodegen-units=2
