#!/bin/bash
set -euo pipefail
out=${1:?fresh directory under work}
mkdir "$out"
rustc +1.95.0 --version
cargo +1.95.0 --version
orig=research/work-items/RE-010-alt-action-deserializers/harness
vendor=$PWD/src/global-constants/vendor/serde_json-1.0.152
location=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json
cp -r "$orig" "$out/harness"
sed -i -e "s|../../../../../src/|$PWD/src/|g" -e "s|../../../../src/|$PWD/src/|g" \
 -e "s|../../RE-012-node115-tuple-line-writers/|$PWD/research/work-items/RE-012-node115-tuple-line-writers/|g" \
 -e 's|src/node-runtime/vendor/serde_json-1.0.154|src/global-constants/vendor/serde_json-1.0.152|g;s/1\.0\.154/1.0.152/g' \
 "$out"/harness/{Cargo.lock,Cargo.toml,readers/Cargo.toml}
deps=$out/deps
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS="-Csave-temps --remap-path-prefix=$vendor=$location" \
 cargo +1.95.0 build --jobs 5 --locked --offline --release --target x86_64-unknown-linux-gnu \
 --manifest-path "$out/harness/Cargo.toml" --target-dir "$deps" --bin alt-action-harness
cp -r src/node115-alt-trading-action-deserialize/src "$out/src"
for item in user:UserOutcomeAction deploy:SpotDeployAction; do
file=$out/src/${item%:*}.rs
name=${item#*:}
sed -i "/pub enum $name {/i\    #[serde(remote = \"Self\")]" "$file"
cat >>"$file" <<RS
impl<'de> serde::Deserialize<'de> for $name {
    #[inline(never)]
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        Self::deserialize(input)
    }
}
RS
done
cat >>"$out/src/lib.rs" <<'RS'

#[inline(never)]
pub fn append_entry<'a>(
    fields: &mut Vec<(serde::__private229::de::Content<'a>, serde::__private229::de::Content<'a>)>,
    key: serde::__private229::de::Content<'a>,
    value: serde::__private229::de::Content<'a>,
) {
    fields.push((key, value));
}
RS
d=$deps/x86_64-unknown-linux-gnu/release/deps
cfg=(--edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency=$deps/release/deps -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on --out-dir "$out" -Ccodegen-units=16)
for lib in serde const_hex alt_u256 bytes chrono; do
 f=("$d"/lib"$lib"-*.rlib)
 test "${#f[@]}" = 1
 cfg+=(--extern "$lib=${f[0]}")
done
crate=node115_alt_trading_action_deserialize
rustc +1.95.0 "${cfg[@]}" --crate-name "$crate" --crate-type rlib "$out/src/lib.rs"
for mode in upper lower ref; do
mkdir "$out/$mode"
lib="$out/lib$crate.rlib"
extra=()
if [[ "$mode" != upper ]]; then
  libs=("$d"/lib"$crate"-*.rlib)
  lib=${libs[0]}
  extra=(--cfg 'feature="io-drop-ref"')
fi
main="$out/$mode/main.rs"
sed '/^    black_box([avmr] as/d; /^fn main()/a\    io_error_users();' "$orig/src/main.rs" >"$main"
sed -n '/^pub trait DropsIoError {/,/^#\[cfg(feature = "json")\]/p' research/work-items/RE-008-alt-state-type-decoders/harness/state/l/src/lib.rs |
 sed '/^#\[cfg(feature = "json")\]/d; /^\/\/\//d; s/size_of::/std::mem::size_of::/g; s/^type JsonReader = .*;/type JsonReader = Action;/' >>"$main"
if [[ "$mode" == ref ]]; then
  sed -i '/fn one<T>.*unsafe/c\    fn one<T>(\&mut self, p: *mut std::io::Error) { std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(_)); std::hint::black_box(p); }' "$main"
fi
opts=(--edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency=$deps/release/deps -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on --out-dir "$out/$mode" -Ccodegen-units=16)
for name in serde serde_json rmp_serde tikv_jemallocator;do
 f=("$d"/lib"$name"-*.rlib)
 opts+=(--extern "$name=${f[0]}")
done
rustc +1.95.0 "${opts[@]}" --crate-name alt_action_harness --extern "$crate=$lib" -Clto=thin -Csave-temps -Cllvm-args=-threads=4 --cfg 'feature="io-drop-value"' "${extra[@]}" "$main"
nm -S --radix=d "$out/$mode/alt_action_harness" | grep 'deserialize..Action\$GT\$11deserialize' | cut -c18-33
done
