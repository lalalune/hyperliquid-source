#!/bin/bash
set -euo pipefail
dir=$1
test ! -e "$dir"
h=research/work-items/RE-010-i3912-action-serializers-rmp0814/harness
mkdir -p "$dir"
deps=${2:-$dir/deps}
if [ "$#" -eq 1 ]; then
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=3 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --jobs 5 --target-dir "$deps" --target x86_64-unknown-linux-gnu --offline --locked --release --manifest-path "$h/Cargo.toml"
fi
n=12
for mode in hint both; do
out=$dir/$mode
mkdir "$out"
d=$deps/x86_64-unknown-linux-gnu/release/deps
cfg=(--edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency=$deps/release/deps -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on -Ccodegen-units=$n --out-dir "$out")
for lib in serde serde_json chrono const_hex;do
 f=("$d"/lib"$lib"-*.rlib)
 cfg+=(--extern "$lib=${f[0]}")
done
git archive 98d620e7ae56af37760ccd44620068d406bd51d7:src/node115-alt-trading-action-serialize src | tar -x -C "$out"
sed -i "s/SideMap<T = Text>(pub (T, T))/SideMap<T = Text>(pub [T; 2])/" "$out/src/outcome.rs"
sed -i '/pub struct Template {/,/^}/s/name_and_description: (Text, Text)/name_and_description: UnvalidatedOutcomeNameAndDescription/' "$out/src/outcome.rs"
cat >> "$out/src/outcome.rs" <<'EOF'
#[derive(Serialize)]
pub struct UnvalidatedOutcomeNameAndDescription(pub crate::unvalidated::UnvalidatedString, pub crate::unvalidated::UnvalidatedString);
EOF
p="$out/src/outcome.rs"
sed -i '/pub struct SettleQuestion2 {/,/^}/s/name_and_description: (Text, Text)/name_and_description: UnvalidatedOutcomeNameAndDescription/' "$p"
sed -i '/^pub struct Template {/,/^}/s/: UnvalidatedOutcomeNameAndDescription,/: crate::types::Plain<UnvalidatedOutcomeNameAndDescription>,/;s/keyword_to_hint: UnvalidatedCollection<L1Map<Text, HintKind>>/keyword_to_hint: UnvalidatedKeywordToHint/' "$p"
if [ "$mode" = both ];then
sed -i '/^pub struct SettleQuestion2 {/,/^}/s/: UnvalidatedOutcomeNameAndDescription,/: crate::types::Plain<UnvalidatedOutcomeNameAndDescription>,/' "$p"
fi
cat >>"$p" <<'RS'
use crate::unvalidated::{UnvalidatedMap,UnvalidatedString};
#[derive(Serialize)]
pub struct UnvalidatedKeyword(pub UnvalidatedString);
#[derive(Serialize)]
pub struct UnvalidatedKeywordToHint(pub UnvalidatedMap<UnvalidatedKeyword, HintKind>);
RS
crate=node115_alt_trading_action_serialize
rustc +1.95.0 "${cfg[@]}" --crate-name "$crate" --crate-type rlib "$out/src/lib.rs"
for lib in rmp_serde tikv_jemallocator; do
 f=("$d"/lib"$lib"-*.rlib)
 cfg+=(--extern "$lib=${f[0]}")
done
rustc +1.95.0 "${cfg[@]}" --crate-name alt_action_harness --extern "$crate=$out/lib$crate.rlib" -Clto=thin -Csave-temps -Cllvm-args=-threads=4 --crate-type bin research/work-items/RE-010-i3912-action-serializers-rmp0814/harness/src/main.rs
done
