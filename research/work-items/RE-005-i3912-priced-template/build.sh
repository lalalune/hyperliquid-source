#!/bin/bash
set -eu
dir=$1
test ! -e "$dir"
h=research/work-items/RE-010-i3912-action-serializers-rmp0814/harness
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=3 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --jobs 5 --target-dir "$dir/deps" --target x86_64-unknown-linux-gnu --offline --locked --release --manifest-path "$h/Cargo.toml"
n=12
for mode in value plain; do
out=$dir/$mode
mkdir "$out"
d=$dir/deps/x86_64-unknown-linux-gnu/release/deps
cfg=(--edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency=$dir/deps/release/deps -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on -Ccodegen-units=$n --out-dir "$out")
for lib in serde serde_json chrono const_hex;do
 f=("$d"/lib"$lib"-*.rlib)
 cfg+=(--extern "$lib=${f[0]}")
done
git archive e8398345f8ca27a2cc60595f7031bc1f887f523a:src/node115-alt-trading-action-serialize src | tar -x -C "$out"
if [ "$mode" = value ]; then
sed -i 's/keyword_to_value: UnvalidatedCollection<L1Map<Text, Text>>/keyword_to_value: UnvalidatedKeywordToValue/' "$out/src/outcome.rs"
cat >> "$out/src/outcome.rs" <<'EOF'
use crate::unvalidated::{UnvalidatedMap, UnvalidatedString};
#[derive(Serialize)]
pub struct UnvalidatedKeyword(pub UnvalidatedString);
#[derive(Serialize)]
pub struct UnvalidatedKeywordToValue(pub UnvalidatedMap<UnvalidatedKeyword, UnvalidatedString>);
EOF
fi
sed -i '/pub struct Template {/,/^}/s/name_and_description: (Text, Text)/name_and_description: UnvalidatedOutcomeNameAndDescription/' "$out/src/outcome.rs"
cat >> "$out/src/outcome.rs" <<'EOF'
#[derive(Serialize)]
pub struct UnvalidatedOutcomeNameAndDescription(pub crate::unvalidated::UnvalidatedString, pub crate::unvalidated::UnvalidatedString);
EOF
crate=node115_alt_trading_action_serialize
rustc +1.95.0 "${cfg[@]}" --crate-name "$crate" --crate-type rlib "$out/src/lib.rs"
for lib in rmp_serde tikv_jemallocator; do
 f=("$d"/lib"$lib"-*.rlib)
 cfg+=(--extern "$lib=${f[0]}")
done
rustc +1.95.0 "${cfg[@]}" --crate-name alt_action_harness --extern "$crate=$out/lib$crate.rlib" -Clto=thin -Csave-temps -Cllvm-args=-threads=4 --crate-type bin research/work-items/RE-010-i3912-action-serializers-rmp0814/harness/src/main.rs
done
