#!/usr/bin/env bash
set -eu
out=$1
prior=research/work-items/RE-005-i3912-vote-map-xx
# Keep the earlier probe as the shared-value-type control.
bash "$prior/build.sh" "$out"
t="$out/action/src/vote_global.rs"
sed -i -E '/(Iii_|Ppp_)\(L1Map/s/L1Map<PerpCoin, Option<Text>>/L1Map<Text, Option<String>>/' "$t"
sed -i '/vote_global::PerpCoin,/d;s/Collect<PerpCoin, Option<Text>>/Collect<Text, Option<String>>/' "$out/harness/src/bin/named.rs"
export CARGO_TARGET_DIR="$PWD/$out" RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=13 CARGO_BUILD_JOBS=2
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$out/harness/Cargo.toml" --features inline-maps --bin named -- -Ccodegen-units=12 -Cllvm-args=-import-instr-limit=250
rel="$out/x86_64-unknown-linux-gnu/release"
tag=$(find "$rel/deps" -samefile "$rel/named" -printf '%f')
mkdir "$out/split"
cp "$rel/deps/$tag".*.rcgu.o "$out/split/"
