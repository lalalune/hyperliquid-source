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
n=24
for mode in distinct inline; do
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
sed -i 's/token: TokenIndex/token: Nonce/' "$out/src/payloads.rs"
sed -i '/^        impl Serialize for.*name.*{/a\            #[inline(always)]' "$out/src/bytes.rs"
sed -i 's/eth_tx_hash: EthTxHash/eth_tx_hash: Hash/' "$out/src/payloads.rs"
cat >>"$out/src/lib.rs" <<'RS'

pub struct ValidatorL1StatusAction(pub Option<types::Address>);

impl Serialize for ValidatorL1StatusAction {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut fields = serializer.serialize_struct("ValidatorL1StatusAction", 1)?;
        fields.serialize_field("v", &self.0)?;
        fields.end()
    }
}
RS
sed -i 's/DecimalString String, //' "$out/src/types.rs"
cat >> "$out/src/types.rs" <<'RS'
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DecimalString(pub String);
impl Serialize for DecimalString {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_newtype_struct("DecimalString", &self.0)
    }
}
RS
sed -i '/^#\[derive(Serialize)\]$/{N; /pub struct UnvalidatedCollection/s/#\[derive(Serialize)\]\n//; P; D;}' "$out/src/unvalidated.rs"
cat >> "$out/src/unvalidated.rs" <<'RS'
impl<T: Serialize> Serialize for UnvalidatedCollection<T> {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_newtype_struct("UnvalidatedCollection", &self.0)
    }
}
RS
python3 - "$out/src/types.rs" <<'PY'
import sys
p=sys.argv[1]
s=open(p).read()
i=s.index('pub struct ScalarUpdates {')
s=s[:s.rindex('#[derive(',0,i)]+s[i:]
open(p,'w').write(s)
PY
cat >> "$out/src/types.rs" <<'RS'

impl Serialize for ScalarUpdates {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut fields = serializer.serialize_struct("ScalarUpdates", 2)?;
        fields.serialize_field("usdtUsdcPx", &self.usdt_usdc_px)?;
        fields.serialize_field("nativePx", &self.native_px)?;
        fields.end()
    }
}
RS
python3 - "$out/src/types.rs" <<'PY'
import sys
p=sys.argv[1]
s=open(p).read()
i=s.index('pub struct MultiSigPayload {')
s=s[:s.rindex('#[derive(',0,i)]+s[i:]
open(p,'w').write(s)
PY
cat >>"$out/src/types.rs" <<'RS'

impl Serialize for MultiSigPayload {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut fields = serializer.serialize_struct("MultiSigPayload", 3)?;
        fields.serialize_field("multiSigUser", &self.multi_sig_user)?;
        fields.serialize_field("outerSigner", &self.outer_signer)?;
        fields.serialize_field("action", &self.action)?;
        fields.end()
    }
}
RS
if [ "$mode" = distinct ];then
sed -i 's/multi_sig_user: Address/multi_sig_user: MultiSigUser/;s/outer_signer: Address/outer_signer: OuterSigner/' "$out/src/types.rs"
cat >>"$out/src/types.rs" <<'RS'

macro_rules! account {
    ($name:ident) => {
        pub struct $name(pub Address);
        impl Serialize for $name {
            #[inline(never)]
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                (self.0).0.serialize(s)
            }
        }
    }
}
account!(MultiSigUser);
account!(OuterSigner);
RS
fi
sed -n '/^struct Displayed/,/^fn keyed/{ /^fn keyed/!p; }' "$main" | sed 's/^fn displayed/pub fn displayed/' >>"$out/src/lib.rs"
sed '/^struct Displayed/,/^fn keyed/{ /^fn keyed/!d; };s/black_box(displayed/black_box(node115_alt_trading_action_serialize::displayed/' "$main" >"$out/main.rs"
main=$out/main.rs
sed -i '/^pub fn main() {/a\    black_box(Vec::<u64>::reserve as fn(\&mut Vec<u64>, usize));' "$main"
crate=node115_alt_trading_action_serialize
rustc +1.95.0 "${cfg[@]}" --crate-name "$crate" --crate-type rlib "$out/src/lib.rs"
cp -r src/node-runtime/vendor/rmp-serde-1.3.0/src "$out/rmp"
cp src/node-runtime/vendor/rmp-serde-1.3.0/README.md "$out/"
sed -i '/^    fn serialize_newtype_struct.*self, name: /i\    #[inline(never)]' "$out/rmp/encode.rs"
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
