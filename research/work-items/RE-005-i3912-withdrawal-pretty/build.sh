#!/bin/bash
set -euo pipefail
dir=$1
mkdir "$dir"
h=research/work-items/RE-010-i3912-action-serializers-rmp0814/harness
deps=${2:-$dir/deps}
if [ "$#" -eq 1 ]; then
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=3 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --jobs 5 --target-dir "$deps" --target x86_64-unknown-linux-gnu --offline --locked --release --manifest-path "$h/Cargo.toml"
fi
d=$deps/x86_64-unknown-linux-gnu/release/deps
cfg=(--remap-path-prefix="$dir=withdrawal-pretty" --edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency=$deps/release/deps -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on)
libs() {
 ext=()
 for lib in "$@";do
  f=("$d"/lib"$lib"-*.rlib)
  test "${#f[@]}" = 1
  ext+=(--extern "$lib=${f[0]}")
 done
}
cp -r src/node-runtime/vendor/serde_json-1.0.154/src "$dir/json"
echo "f2b8cc0b97e30c49dbc58698fa22c14a7d56ea616cdb57b067835a59af49a75f  $dir/json/ser.rs" | sha256sum -c -
sed -i '619s/inline/inline(never)/' "$dir/json/ser.rs"
libs serde_core itoa memchr zmij
rustc +1.95.0 "${cfg[@]}" --crate-name serde_json --crate-type lib "${ext[@]}" --cfg 'feature="raw_value"' --cfg 'feature="std"' --cfg 'feature="unbounded_depth"' --cfg 'fast_arithmetic="64"' --out-dir "$dir" "$dir/json/lib.rs"
cfg+=(-Ldependency="$dir" --extern "serde_json=$dir/libserde_json.rlib")
libs serde chrono const_hex rmp_serde tikv_jemallocator
for mode in direct two shared; do
out=$dir/$mode
mkdir "$out"
git archive df04e8870df62d254a1da12af7b7d145749e8f97:src/node115-alt-trading-action-serialize src | tar -x -C "$out"
sed -i 's/eth_tx_hash: EthTxHash/eth_tx_hash: Hash/' "$out/src/payloads.rs"
sed -i '/^        impl Serialize for.*name.*{/a\            #[inline(always)]' "$out/src/bytes.rs"
sed -i '/^pub fn serialize_raw/i#[inline(never)]' "$out/src/hex.rs"
if [[ $mode != shared ]]; then
 sed -i '/pub struct VoteEthFinalizedWithdrawalAction {/,/^    }/{s/user: Address,/user: H160,/;s/destination: Address,/destination: Plain<H160>,/;}' "$out/src/payloads.rs"
fi
if [[ $mode == direct ]]; then
 sed -i '/pub struct VoteEthFinalizedWithdrawalAction {/,/^    }/s/usd: Units,/usd: u64,/' "$out/src/payloads.rs"
fi
crate=node115_alt_trading_action_serialize
rustc +1.95.0 "${cfg[@]}" "${ext[@]}" -Ccodegen-units=12 --out-dir "$out" --crate-name "$crate" --crate-type rlib "$out/src/lib.rs"
rustc +1.95.0 "${cfg[@]}" "${ext[@]}" -Ccodegen-units=12 --out-dir "$out" --crate-name alt_action_harness --extern "$crate=$out/lib$crate.rlib" -Clto=thin -Csave-temps -Cllvm-args=-threads=4 --crate-type bin "$h/src/main.rs"
done
