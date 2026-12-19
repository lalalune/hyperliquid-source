#!/usr/bin/env bash
# Use the prior JSON packet's preparation steps, stopping before compilation.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
base=research/work-items/RE-011-evm-compact-5b63c30
fields=research/work-items/RE-011-evm-json-fields-5b640d0
out=$1
mkdir "$out-input"
sed '/^pub struct Signature {/,$d' "$base/block.rs" | sed '$d' > "$out-input/block.rs"
cat "$fields/fields.rs" >> "$out-input/block.rs"
sed -n '/^type Address = /,$p' "$base/block.rs" >> "$out-input/block.rs"
sed '/^v=[$]PWD/,$d' "$base/build.sh" > "$out-input/prepare.sh"
bash "$out-input/prepare.sh" "$out" vec
src=$out/src
main=$src/src/main.rs
sed -i '/^mod quantity {/,/^}/d; /^mod optional {/,/^}/d; /^pub mod wide {/,/^}/d; /^pub type TxKind =/d
    s/default, with = "optional"/default, skip_serializing_if="Option::is_none", with = "optional"/' "$main"
cat "$here/quantities.rs" >> "$main"
case "$2" in
compact) ;;
pretty) sed -i 's/to_vec(m)/to_vec_pretty(m)/' "$main"
        if [[ $3 == 2 ]]; then cat "$here/retain.rs" >> "$main"; fi ;;
*) exit 2 ;;
esac
if [[ ${4:-} == renamed ]]; then
    sed -i 's/enum TransactionWire { Legacy(/enum TransactionWire { LegacX(/' "$main"
fi
cp -R src/node115-db/vendor/ruint-1.21.1 "$src/ruint"
# Inline the vendor serialization path in this build copy only. Preserve line 48.
sed -i '/^impl<const BITS: usize, const LIMBS: usize> Serialize for Uint/,/^}/ {
    /    fn serialize</i\    #[inline(always)]
}
s/    fn serialize_human/    #[inline(always)] fn serialize_human/
s/    fn write_hex/    #[inline(always)] fn write_hex/' "$src/ruint/src/support/serde.rs"
sed -i '/^\[dependencies\]/a ruint = { path = "ruint", version = "=1.21.1", default-features = false, features = ["std", "serde"] }
    /\[workspace\]/a exclude = ["ruint"]' "$src/Cargo.toml"
cp "$here/Cargo.lock" "$src/"
reg=$(echo "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/serde_json-1.0.154)
v=/home/ubuntu/hl/code_Mainnet/z_vendor
export RUSTFLAGS="--remap-path-prefix=$reg=$v/serde_json --remap-path-prefix=ruint=$v/ruint --remap-path-prefix=$(realpath "$src/ruint")=$v/ruint"
cargo +1.95.0 rustc --release --offline --locked -j4 --manifest-path "$src/Cargo.toml" \
    --target-dir "$out/target" -- -Csave-temps -Ccodegen-units="$3"
