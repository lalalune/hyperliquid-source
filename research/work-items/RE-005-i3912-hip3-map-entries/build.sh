#!/usr/bin/env bash
# RE-005 #3912. The repository root is the working directory.
set -eu
out=$1
test ! -e "$out"
here=$(dirname "$0")
mkdir "$out"
cp -R research/work-items/RE-010-i3912-action-serializers-rmp0814/harness "$out/"
cp -R src/node115-alt-trading-action-serialize "$out/action"
sed -i 's|path = "../|path = "../../../src/|g' "$out/action/Cargo.toml"
sed -i 's|../../../../src/|../../../src/|g;s|../../RE-012-|../../../research/work-items/RE-012-|;s|../../../src/node115-alt-trading-action-serialize|../action|' "$out/harness/Cargo.toml"
sed -Ei '/^        Set(MarginTableIds|OpenInterestCaps|FundingMultipliers|FundingInterestRates|FundingClamps|MarginModes|DeployerFees)\(/s/UnvalidatedVec<\(Coin, (.*)\)>/UnvalidatedMap<Coin, \1>/' "$out/action/src/deploy.rs"
cp -R src/node-runtime/vendor/rmp-serde-1.3.0 "$out/rmp-serde"
sed -i 's|../../../src/node-runtime/vendor/rmp-serde-1.3.0|../rmp-serde|' "$out/harness/Cargo.toml"
sed -i '680i\    #[inline(always)]
760i\    #[inline(never)]' "$out/rmp-serde/src/encode.rs"
sed -i '/pub fn iter(\&self)/i\    #[inline(always)]
s/#\[cfg_attr(feature = "inline-maps", inline)\]/#[inline(always)]/' "$out/action/src/types.rs"
t="$out/action/src/types.rs"
sed -i 's/s.collect_seq(self.iter())/s.collect_seq(Rows(match self {Self::Ring(d)=>SmallIter::Ring(d.iter()),Self::Tree(t)=>SmallIter::Tree(t.iter())}))/' "$t"
echo 'use std::collections::{btree_map,vec_deque};' >>"$t"
sed -n '51,69p' research/work-items/RE-002-node115-vendored-p20-rmp-containers/lib/lib.rs >>"$t"
cp "$here/hip.rs" "$out/harness/src/bin/named.rs"
export CARGO_TARGET_DIR="$PWD/$out" RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=13 CARGO_BUILD_JOBS=2
for mode in word optional; do
    if [ "$mode" = optional ]; then
        sed -i 's/SetOpenInterestCaps(UnvalidatedMap<Coin, u64>)/SetOpenInterestCaps(UnvalidatedMap<Coin, Option<u64>>)/' "$out/action/src/deploy.rs"
    fi
    cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
        --manifest-path "$out/harness/Cargo.toml" --features inline-maps --bin named -- -Ccodegen-units=12 -Cllvm-args=-import-instr-limit=250
    rel="$out/x86_64-unknown-linux-gnu/release"
    tag=$(find "$rel/deps" -samefile "$rel/named" -printf '%f')
    mkdir "$out/$mode"
    cp "$rel/deps/$tag".*.rcgu.o "$out/$mode/"
done
