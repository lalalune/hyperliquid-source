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
n=12
for mode in direct derived original vote; do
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
if [ "$mode" != original ]; then
sed -i 's/token: TokenIndex/token: Nonce/' "$out/src/payloads.rs"
sed -i '/^        impl Serialize for.*name.*{/a\            #[inline(always)]' "$out/src/bytes.rs"
if [ "$mode" = direct ] || [ "$mode" = vote ]; then
 if [ "$mode" = vote ]; then
    sed -i 's/eth_tx_hash: EthTxHash/eth_tx_hash: Hash/' "$out/src/payloads.rs"
    sed -i 's/Units u64, //' "$out/src/types.rs"
    types=(Units)
 else
    sed -i 's/Nonce u64, Units u64, //' "$out/src/types.rs"
    types=(Nonce Units)
 fi
 for ty in "${types[@]}";do
 cat >>"$out/src/types.rs" <<RS
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct $ty(pub u64);
impl Serialize for $ty {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.0)
    }
}
RS
 done
fi
sed -n '/^struct Displayed/,/^fn keyed/{ /^fn keyed/!p; }' "$main" | sed 's/^fn displayed/pub fn displayed/' >>"$out/src/lib.rs"
sed '/^struct Displayed/,/^fn keyed/{ /^fn keyed/!d; };s/black_box(displayed/black_box(node115_alt_trading_action_serialize::displayed/' "$main" >"$out/main.rs"
main=$out/main.rs
fi
crate=node115_alt_trading_action_serialize
rustc +1.95.0 "${cfg[@]}" --crate-name "$crate" --crate-type rlib "$out/src/lib.rs"
for lib in rmp_serde tikv_jemallocator; do
 f=("$d"/lib"$lib"-*.rlib)
 cfg+=(--extern "$lib=${f[0]}")
done
rustc +1.95.0 "${cfg[@]}" --crate-name alt_action_harness --extern "$crate=$out/lib$crate.rlib" -Clto=thin -Csave-temps -Cllvm-args=-threads=4 --crate-type bin "$main"
done
