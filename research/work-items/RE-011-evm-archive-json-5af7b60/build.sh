#!/usr/bin/env bash
# RE-011 #3918. Compile the compact and pretty instantiations together.
set -eu
items=research/work-items
prior=$items/RE-011-evm-pretty-4212780
mkdir "$1"
cp -R "$items/RE-011-node115-evm-reth115-json-22eb100/harness" "$1/src"
src=$1/src
sed -i 's/derive(Clone, Serialize)/derive(Serialize)/' "$src/hlevm/src/lib.rs"
cat "$prior/clone.rs" >> "$src/hlevm/src/lib.rs"
sed -i '/^#\[derive(Serialize)\]$/d' "$src/rethp/src/lib.rs"
sed 's/inline(never)/inline(always)/' "$prior/sealed.rs" >> "$src/rethp/src/lib.rs"
sed -i '/let v = dump/i\    std::hint::black_box(serde_json::to_vec(\&m).unwrap());' "$src/src/main.rs"
if [[ ${2:-} == renamed ]]; then
    sed -i '/^    Reth115(/i\    #[serde(rename = "Reth116")]' "$src/hlevm/src/lib.rs"
fi
v=$PWD/src/node-runtime/vendor
export RUSTFLAGS="--remap-path-prefix=$v/serde_json-1.0.154=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
cargo +1.95.0 --config 'source.crates-io.replace-with="vendored"' \
    --config "source.vendored.directory=\"$v\"" rustc --release --offline --locked -j5 \
    --manifest-path "$src/Cargo.toml" --target-dir "$1/target" -- -Csave-temps -Ccodegen-units=4
