#!/bin/bash
set -euo pipefail
dir=$1
test ! -e "$dir"
mkdir -p "$dir"
h=research/work-items/RE-010-i3912-action-serializers-rmp0814/harness
deps=${2:-$dir/deps}
if [ "$#" -eq 1 ]; then
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=3 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --jobs 5 --target-dir "$deps" --target x86_64-unknown-linux-gnu --offline --locked --release --manifest-path "$h/Cargo.toml"
fi
n=18
for mode in hint always; do
out=$dir/$mode
mkdir "$out"
d=$deps/x86_64-unknown-linux-gnu/release/deps
cfg=(--edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency=$deps/release/deps -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on -Ccodegen-units=$n --out-dir "$out")
for lib in serde serde_json chrono const_hex;do
 f=("$d"/lib"$lib"-*.rlib)
 cfg+=(--extern "$lib=${f[0]}")
done
git archive df04e8870df62d254a1da12af7b7d145749e8f97:src/node115-alt-trading-action-serialize src | tar -x -C "$out"
main=$h/src/main.rs
sed -i '/^#\[derive(Clone, Serialize)\]$/{N; /serde(into = "TwapWireSerde")/s/.*/#[derive(Clone)]/; P; D;}; /^#\[derive(Serialize)\]$/{N; /pub struct TwapWireSerde/s/#\[derive(Serialize)\]\n//; P; D;}; /fn from(twap: Twap)/i\    #[inline(always)]' "$out/src/types.rs"
cat >> "$out/src/types.rs" <<'RS'
impl Serialize for Twap {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        TwapWireSerde::from(self.clone()).serialize(serializer)
    }
}
impl Serialize for TwapWireSerde {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut fields = serializer.serialize_struct("TwapWireSerde", 6)?;
        fields.serialize_field("a", &self.a)?;
        fields.serialize_field("b", &self.b)?;
        fields.serialize_field("s", &self.s)?;
        fields.serialize_field("r", &self.r)?;
        fields.serialize_field("m", &self.m.0)?;
        crate::payloads::twap_order::write_flag(&mut fields, "t", &self.t)?;
        fields.end()
    }
}
RS
sed -n '/^struct Displayed/,/^fn keyed/{ /^fn keyed/!p; }' "$main" | sed 's/^fn displayed/pub fn displayed/' >>"$out/src/lib.rs"
sed '/^struct Displayed/,/^fn keyed/{ /^fn keyed/!d; };s/black_box(displayed/black_box(node115_alt_trading_action_serialize::displayed/' "$main" >"$out/main.rs"
main=$out/main.rs
sed -i '/^#\[derive(Serialize)\]$/{N; /serde(rename_all = "camelCase")/{N; /pub struct TriggerWireSerde/s/.*/pub struct TriggerWireSerde {/; }; P; D;}' "$out/src/types.rs"
cat >> "$out/src/types.rs" <<'RS'

impl Serialize for TriggerWireSerde {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut fields = serializer.serialize_struct("TriggerWireSerde", 3)?;
        crate::payloads::twap_order::write_flag(&mut fields, "isMarket", &self.is_market)?;
        fields.serialize_field("triggerPx", &self.trigger_px)?;
        fields.serialize_field("tpsl", &self.tpsl)?;
        fields.end()
    }
}
RS
if [ "$mode" = hint ]; then
    sed -i '/^impl Serialize for TwapWireSerde {/,+1s/inline(always)/inline/' "$out/src/types.rs"
fi
sed -i '$d' "$out/src/payloads.rs"
sed -n '/^pub struct TriggerWireSerde {/,/^}/p; /^impl Serialize for TriggerWireSerde {/,/^}/p' "$out/src/types.rs" >> "$out/src/payloads.rs"
sed -i '/^pub struct TriggerWireSerde {/,/^}/d; /^impl Serialize for TriggerWireSerde {/,/^}/d' "$out/src/types.rs"
echo 'use crate::payloads::twap_order::TriggerWireSerde;' >> "$out/src/types.rs"
cat >> "$out/src/payloads.rs" <<'RS'
    use serde::{Serializer, ser::SerializeStruct};
    #[inline(never)]
    pub fn write_flag<T: SerializeStruct>(s: &mut T, name: &'static str, value: &bool) -> Result<(), T::Error> {
        s.serialize_field(name, value)
    }
}
RS
sed -i '/^pub fn main() {/a\    black_box(Vec::<u64>::reserve as fn(\&mut Vec<u64>, usize));' "$main"
crate=node115_alt_trading_action_serialize
rustc +1.95.0 "${cfg[@]}" --crate-name "$crate" --crate-type rlib "$out/src/lib.rs"
cp -r src/node-runtime/vendor/rmp-serde-1.3.0/src "$out/rmp"
cp src/node-runtime/vendor/rmp-serde-1.3.0/README.md "$out/"
extra=()
for lib in rmp byteorder;do
 f=("$d"/lib"$lib"-*.rlib)
 extra+=(--extern "$lib=${f[0]}")
done
rustc +1.95.0 "${cfg[@]}" "${extra[@]}" --crate-name rmp_serde --crate-type rlib "$out/rmp/lib.rs"
cfg+=(--extern "rmp_serde=$out/librmp_serde.rlib")
for lib in tikv_jemallocator; do
 f=("$d"/lib"$lib"-*.rlib)
 cfg+=(--extern "$lib=${f[0]}")
done
rustc +1.95.0 "${cfg[@]}" --crate-name alt_action_harness --extern "$crate=$out/lib$crate.rlib" -Clto=thin -Csave-temps -Cllvm-args=-threads=4 --crate-type bin "$main"
done
