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
export CARGO_BUILD_JOBS=2 RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
export CARGO_TARGET_DIR="$PWD/$out/target"
model=$T/$S/src/vote_global.rs
for variant in plain usize renamed; do
    case "$variant" in
        usize) sed -i '/pub struct Window {/,/^}/s/pub n: crate::types::Plain<u64>/pub n: usize/' "$model" ;;
        renamed) sed -i '/pub struct Window {/,/^}/ { s/pub n:/#[serde(rename = "a")] pub n:/; s/pub m:/#[serde(rename = "o")] pub m:/; }' "$model" ;;
    esac
    echo "Building $variant"
    cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
        --manifest-path "$T/$D/Cargo.toml" --bin alt-action-harness \
        --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-link-lib=["c"]' \
        --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' \
        -- -Ccodegen-units=3 -Clinker=true
    mkdir "$out/$variant"
    cp "$CARGO_TARGET_DIR"/x86_64-unknown-linux-gnu/release/deps/alt_action_harness-*.rcgu.o "$out/$variant/"
done
