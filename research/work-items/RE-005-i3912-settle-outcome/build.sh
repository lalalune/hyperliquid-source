#!/bin/bash
set -eu
dir=$1
test ! -e "$dir"
h=research/work-items/RE-010-i3912-action-serializers-rmp0814/harness
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=3 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --jobs 5 --target-dir "$dir/deps" --target x86_64-unknown-linux-gnu --offline --locked --release --manifest-path "$h/Cargo.toml"
n=12
for mode in value tuple; do
out=$dir/$mode
mkdir "$out"
d=$dir/deps/x86_64-unknown-linux-gnu/release/deps
cfg=(--edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency=$dir/deps/release/deps -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on -Ccodegen-units=$n --out-dir "$out")
for lib in serde serde_json chrono const_hex;do
 f=("$d"/lib"$lib"-*.rlib)
 cfg+=(--extern "$lib=${f[0]}")
done
git archive 98d620e7ae56af37760ccd44620068d406bd51d7:src/node115-alt-trading-action-serialize src | tar -x -C "$out"
if [ "$mode" = value ]; then
  sed -i "s/SideMap<T = Text>(pub (T, T))/SideMap<T = Text>(pub [T; 2])/" "$out/src/outcome.rs"
fi
sed -i '/pub struct OutcomeSettlement {/,/^}/s/name_and_description: (Text, Text)/name_and_description: UnvalidatedOutcomeNameAndDescription/' "$out/src/outcome.rs"
cat >> "$out/src/outcome.rs" <<'EOF'
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct UnvalidatedOutcomeNameAndDescription(pub Text, pub Text);

impl Serialize for UnvalidatedOutcomeNameAndDescription {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, writer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTupleStruct;
        let mut pair = writer.serialize_tuple_struct("UnvalidatedOutcomeNameAndDescription", 2)?;
        pair.serialize_field(&self.0)?;
        pair.serialize_field(&self.1)?;
        pair.end()
    }
}
EOF
crate=node115_alt_trading_action_serialize
rustc +1.95.0 "${cfg[@]}" --crate-name "$crate" --crate-type rlib "$out/src/lib.rs"
for lib in rmp_serde tikv_jemallocator; do
 f=("$d"/lib"$lib"-*.rlib)
 cfg+=(--extern "$lib=${f[0]}")
done
rustc +1.95.0 "${cfg[@]}" --crate-name alt_action_harness --extern "$crate=$out/lib$crate.rlib" -Clto=thin -Csave-temps -Cllvm-args=-threads=4 --crate-type bin research/work-items/RE-010-i3912-action-serializers-rmp0814/harness/src/main.rs
done
