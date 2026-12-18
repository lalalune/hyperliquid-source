#!/usr/bin/env bash
set -eu
# Run from the repository root. Scratch-only map model from the RE-010 decoder.
out=$1
test ! -e "$out"
mkdir -p "$out"
D=research/work-items/RE-010-alt-action-serializers/harness
T="$out/tree"
mkdir -p "$T/research/work-items"
cp -r --parents "$D" "$T"
S=src/node115-alt-trading-action-serialize
cp -r --parents "$S" "$T"
for p in src/*; do
    if [ -d "$p" ] && [ "$p" != "$S" ]; then ln -s "$PWD/$p" "$T/src/"; fi
done
sed -Ei '/^        Set(MarginTableIds|OpenInterestCaps|FundingMultipliers|FundingInterestRates|FundingClamps|MarginModes|DeployerFees)\(/s/UnvalidatedVec<\(Coin, (.*)\)>/UnvalidatedMap<Coin, \1>/' "$T/$S/src/deploy.rs"
p=research/work-items/RE-012-node115-tuple-line-writers
ln -s "$PWD/$p" "$T/$p"
sed -i 's/node115_alt_trading_action_serialize::to_json(a)/serde_json::to_vec(a)/' "$T/$D/src/main.rs"
# Retain the jj wrapper. Change only the cap value relative to that build.
grep -Fq 'Jj_(u8),' "$T/$S/src/vote_global.rs"
sed -i 's/Jj_(u8)/Jj_(crate::types::Plain<u8>)/' "$T/$S/src/vote_global.rs"
sed -i "s/SetOpenInterestCaps(UnvalidatedMap<Coin, u64>)/SetOpenInterestCaps(UnvalidatedMap<Coin, Option<u64>>)/" "$T/$S/src/deploy.rs"
patch --fuzz=0 -s -d "$T" -p0 <"$(dirname "$0")/project.patch"
export CARGO_BUILD_JOBS=5 RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
for repeat in first second; do
    export CARGO_TARGET_DIR="$PWD/$out/$repeat"
    cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
        --manifest-path "$T/$D/Cargo.toml" --bin alt-action-harness -- -Ccodegen-units=3
done
