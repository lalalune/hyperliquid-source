#!/bin/bash
set -eu
name=$1
dst="work/json5/$name/probes/state"
mkdir -p "$(dirname "$dst")"
test ! -e "$dst"
cp -R research/work-items/RE-008-alt-state-type-decoders/harness/state "$dst"
file=$dst/l/src/lib.rs
cat "$(dirname "$0")/profile.rs" >>"$file"
if [[ ${2:-} == control ]]; then sed -i "/^    black_box(\(CSigner\|Address\)::deserialize::<ContentDeserializer/d" "$file"; fi
sed -i "/^    io_error_users();/a\    buffered_profiles();" "$file"
export CARGO_TARGET_DIR="$PWD/work/json5/$name"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true -C llvm-args=-import-instr-limit=70 --remap-path-prefix=$PWD/src/node-runtime/vendor/serde-1.0.229=/home/ubuntu/hl/code_Mainnet/z_vendor/serde"
cd "$dst"
cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu -j3 --features json,vote-tracker
