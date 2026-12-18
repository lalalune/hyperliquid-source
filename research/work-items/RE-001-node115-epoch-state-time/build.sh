#!/bin/bash
set -eu
src=research/work-items/RE-007-node115-dex-registry-identity-batch-9/harness
dir=work/start4/$1
test ! -e "$dir"
mkdir -p "$dir"
cp -R "$src" "$dir/harness"
file=$dir/harness/l/src/lib.rs
test "$(grep -c one_hour "$file")" = 2
grep -F 'pub fn one_hour() -> std::num::NonZeroU64 { std::num::NonZeroU64::new(3_600).unwrap() }' "$file"
sed -i -e '/pub fn one_hour()/s/3_600/3_153_600_000/' -e 's/one_hour/hundred_years/g' "$file"
sed -i "/pub struct EpochState {/s/pub start_time:/#[serde(default = \"missing::unix_epoch\")] pub start_time:/" "$file"
export CARGO_TARGET_DIR="$PWD/$dir/target"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C llvm-args=-import-instr-limit=70"
cd "$dir/harness"
cargo +1.95.0 build --release --offline --locked -j3
