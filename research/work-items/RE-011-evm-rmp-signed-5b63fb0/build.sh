#!/usr/bin/env bash
set -eu
here=$(cd "$(dirname "$0")" && pwd)
h=research/work-items/RE-011-node115-evm-block-writers/harness
mkdir "$1"
out=$(realpath "$1")
cp -R "$h" "$out/src"
patch -d "$out/src" -p1 < "$here/shape.patch"
sed -i "s|../../../../src/|$PWD/src/|g" "$out/src/Cargo.toml"
if [[ ${2:-} = renamed ]]; then
    sed -i '/pub transaction: TransactionWire/i\    #[serde(rename = "transactioX")]
        s/enum TransactionWire { Legacy(/enum TransactionWire { LegacX(/' "$out/src/w/src/lib.rs"
fi
export CARGO_TARGET_DIR="$out/target"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 --remap-path-prefix=$PWD/src/node-runtime/vendor/serde_json-1.0.154=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
(cd "$out/src" && cargo +1.95.0 build --release --offline --locked -j3 \
  --config profile.release.package.evm_ser.codegen-units=10)
