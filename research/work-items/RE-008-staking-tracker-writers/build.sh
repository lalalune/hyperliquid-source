#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
out=$1
base=research/work-items/RE-008-node115-staking-record-writers/harness
mkdir -p "$out"
cp -R "$base" "$out/"
sed -i "s@../../../../src/@$PWD/src/@g;s@../../RE-012-node115@$PWD/research/work-items/RE-012-node115@" "$out/harness/Cargo.toml"
cat "$p/tracker.rs" >>"$out/harness/src/types.rs"
sed -i '/^    validator_stakes Uses/i\    tracker Uses<EpochTracker>,' "$out/harness/src/main.rs"
if [ "${2-}" = primitive ]; then
    sed -i 's/initial_round: Round/initial_round: u64/;s/period: NRounds/period: u64/;s/current_round: Round/current_round: u64/' "$out/harness/src/types.rs"
fi
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --manifest-path "$out/harness/Cargo.toml" \
    --target-dir "$out/target" -j4 --locked --offline --release --target x86_64-unknown-linux-gnu
