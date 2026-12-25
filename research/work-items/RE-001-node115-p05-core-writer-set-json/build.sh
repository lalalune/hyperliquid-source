#!/usr/bin/env bash
# Usage (from the repository root): build.sh NAME [IMPORT_LIMIT]. Objects land in work/p05-cwset/NAME/target.
# The probe is the RE-008 state harness, built as RE-001-node115-staking-validator-set-json/build.sh builds it
# (feature json), plus one more reader use: serde_json::from_str::<BTreeSet<(u8, usize)>>.
set -eu
name=$1
limit=${2:-75}
dst="work/p05-cwset/$name/probes/state"
test ! -e "work/p05-cwset/$name"
mkdir -p "$(dirname "$dst")"
cp -R research/work-items/RE-008-alt-state-type-decoders/harness/state "$dst"
file=$dst/l/src/lib.rs
grep -F "pub struct EpochState { pub validator_states: L1Map<Validator, ValidatorState>, pub start_time: Time }" "$file"
sed -i "/pub struct EpochState {/s/pub start_time:/#[serde(default = \"missing::unix_epoch\")] pub start_time:/" "$file"
test "$(grep -c "^    use_it::<trackers::AgentTracker>(b);\$" "$file")" = 1
sed -i "s/^    use_it::<trackers::AgentTracker>(b);\$/&\n    use_it::<std::collections::BTreeSet<(u8, usize)>>(b);/" "$file"
test "$(grep -c "BTreeSet<(u8, usize)>" "$file")" = 1
export CARGO_TARGET_DIR="$PWD/work/p05-cwset/$name/target"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true -C llvm-args=-import-instr-limit=$limit"
cd "$dst"
cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu -j3 --features json
