#!/bin/bash
set -eu
name=$1
dst="work/json5/$name/probes/state"
mkdir -p "$(dirname "$dst")"
test ! -e "$dst"
cp -R research/work-items/RE-008-alt-state-type-decoders/harness/state "$dst"
file=$dst/l/src/lib.rs
grep -F 'pub struct EpochState { pub validator_states: L1Map<Validator, ValidatorState>, pub start_time: Time }' "$file"
sed -i '/pub struct EpochState {/s/pub start_time:/#[serde(default = "missing::unix_epoch")] pub start_time:/' "$file"
export CARGO_TARGET_DIR="$PWD/work/json5/$name"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true --remap-path-prefix=$PWD/src/node-runtime/vendor/serde_json-1.0.154=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
cd "$dst"
cargo +1.95.0 rustc -p alt_state_decode_bin --release --offline --locked --target x86_64-unknown-linux-gnu -j2 --features json,vote-tracker --config "profile.release.package.alt_state_decode.codegen-units=${2:-4}" -- -Cllvm-args=-import-instr-limit=89
