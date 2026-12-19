#!/usr/bin/env bash
# First argument is a completed RE-011-evm-rmp-signed-5b63fb0 build.
set -eu
out=$2
mkdir "$out"
cp -R "$1/src" "$out/src"
src=$out/src
cp -R src/node115-db/vendor/ruint-1.21.1 "$src/ruint"
# Inline the vendor serialization path in this build copy only. Preserve line 48.
sed -i '/^impl<const BITS: usize, const LIMBS: usize> Serialize for Uint/,/^}/ {
    /    fn serialize</i\    #[inline(always)]
}
s/    fn serialize_human/    #[inline(always)] fn serialize_human/
s/    fn write_hex/    #[inline(always)] fn write_hex/' "$src/ruint/src/support/serde.rs"
sed -i 's@^ruint = .*@ruint = { path = "ruint" }@; /\[workspace\]/a exclude = ["ruint"]' "$src/Cargo.toml"
if [[ ${3:-} = vec ]]; then
    sed -i 's/    fn serialize_binary/    #[inline(always)] fn serialize_binary/' "$src/ruint/src/support/serde.rs"
    cp -R src/node115-db/vendor/rmp-0.8.14 "$src/rmp"
    sed -i '/^pub fn write_bin/i #[inline(always)]' "$src/rmp/src/encode/bin.rs"
    sed -i 's@^rmp = .*@rmp = { path = "rmp" }@;s/exclude = \["ruint"\]/exclude = ["ruint", "rmp"]/' "$src/Cargo.toml"
    cp -R src/node-runtime/vendor/rmp-serde-1.3.0 "$src/rmp-serde"
    sed -i '/^    fn serialize_bytes(self, value: /i #[inline(always)]' "$src/rmp-serde/src/encode.rs"
    sed -i 's@^rmp-serde = .*@rmp-serde = { path = "rmp-serde" }@;s/"ruint", "rmp"/"ruint", "rmp", "rmp-serde"/' "$src/Cargo.toml"
fi
export CARGO_TARGET_DIR="$PWD/$out/target"
export RUSTFLAGS="--remap-path-prefix=ruint=/home/ubuntu/hl/code_Mainnet/z_vendor/ruint -C symbol-mangling-version=v0 --remap-path-prefix=$PWD/$src/ruint=/home/ubuntu/hl/code_Mainnet/z_vendor/ruint --remap-path-prefix=$PWD/src/node-runtime/vendor/serde_json-1.0.154=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
(cd "$src" && cargo +1.95.0 build -p evm_ser_bin --release --offline --locked -j3)
payload=research/work-items/RE-011-evm-eip2930-5b5faa0/build.sh
if [[ ${3:-} = vec ]]; then
    sed 's/codegen-units=16/codegen-units=8/' "$payload" > "$out/vec.sh"
    payload="$out/vec.sh"
fi
bash "$payload" "$out" "$out/obj"
