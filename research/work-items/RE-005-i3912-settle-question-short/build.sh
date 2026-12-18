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
for mode in forwarded baseline; do
out=$dir/$mode
mkdir "$out"
d=$deps/x86_64-unknown-linux-gnu/release/deps
cfg=(--edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency=$deps/release/deps -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on -Ccodegen-units=$n --out-dir "$out")
for lib in serde serde_json chrono const_hex;do
 f=("$d"/lib"$lib"-*.rlib)
 cfg+=(--extern "$lib=${f[0]}")
done
git archive dce6a79d39c7fea7c437df44c23e268ec8213fce:src/node115-alt-trading-action-serialize src | tar -x -C "$out"
sed -i '/pub struct SettleQuestion2 {/,/^}/s/name_and_description: (Text, Text)/name_and_description: UnvalidatedOutcomeNameAndDescription/' "$out/src/outcome.rs"
cat >> "$out/src/outcome.rs" <<'EOF'
#[derive(Serialize)]
pub struct UnvalidatedOutcomeNameAndDescription(pub crate::unvalidated::UnvalidatedString, pub crate::unvalidated::UnvalidatedString);
EOF
if [ "$mode" = forwarded ]; then
  sed -i '/^pub struct SettleQuestion2 {/,/^}/s/: UnvalidatedOutcomeNameAndDescription,/: crate::types::Plain<UnvalidatedOutcomeNameAndDescription>,/' "$out/src/outcome.rs"
fi
crate=node115_alt_trading_action_serialize
rustc +1.95.0 "${cfg[@]}" --crate-name "$crate" --crate-type rlib "$out/src/lib.rs"
for lib in rmp_serde tikv_jemallocator; do
 f=("$d"/lib"$lib"-*.rlib)
 cfg+=(--extern "$lib=${f[0]}")
done
rustc +1.95.0 "${cfg[@]}" --crate-name alt_action_harness --extern "$crate=$out/lib$crate.rlib" -Clto=thin -Csave-temps -Cllvm-args=-threads=4 --crate-type bin research/work-items/RE-010-i3912-action-serializers-rmp0814/harness/src/main.rs
done
