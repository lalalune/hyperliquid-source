#!/usr/bin/env bash
set -eu
lib=$1
out=$2
deps=$lib/x86_64-unknown-linux-gnu/release/deps
mkdir "$out"
cp -r src/node-runtime/vendor/serde_json-1.0.154/src "$out"/
cp src/node-runtime/vendor/serde_json-1.0.154/{README.md,Cargo.toml} "$out"/
sed -i '/^fn format_escaped_str_contents</i#[inline(never)]' "$out/src/ser.rs"
e=()
for name in itoa memchr serde_core zmij;do
  rlib=("$deps/lib$name"-*.rlib)
  test "${#rlib[@]}" = 1
  e+=(--extern "$name=${rlib[0]}")
done
rustc +1.95.0 --crate-name serde_json --cfg 'fast_arithmetic="64"' --edition=2021 --crate-type rlib -O --target x86_64-unknown-linux-gnu -Ccodegen-units=4 -Cembed-bitcode=yes -Coverflow-checks=yes -L dependency="$deps" "${e[@]}" --cfg 'feature="std"' --cfg 'feature="default"' --cfg 'feature="raw_value"' --cfg 'feature="unbounded_depth"' --out-dir "$out" "$out/src/lib.rs"
base=$out
p=research/work-items/RE-005-i3912-vote-pretty
h=research/work-items/RE-002-i3929-p12-vote-action-pretty-json/harness/src
for case in wrapped scalar stock; do
out=$base/$case
ty=Value
if [[ $case == scalar ]]; then ty=u64; fi
mkdir "$out"
patch -s -o "$out/vote_action.rs" "$h/vote_action.rs" <"$p/vote_action.patch"
patch -s -o "$out/test.rs" "$h/main.rs" <"$p/main.patch"
sed -n '/^pub enum Mode {/,/^}/p' src/node115-alt-trading-action-serialize/src/vote_global.rs | sed '1i#[derive(Serialize)]' | sed "s/M(u64)/M($ty)/" >>"$out/vote_action.rs"
echo "#[derive(Serialize)] pub struct OtherMode(pub Mode);" >>"$out/vote_action.rs"
sed -i '/vote_action::retain/a\    black_box(vote_action::Mode::serialize::<Sink> as *const ());' "$out/test.rs"
deps=$lib/x86_64-unknown-linux-gnu/release/deps
args=(rustc +1.95.0 -Awarnings -O -Coverflow-checks=yes --edition=2021
      -L dependency="$deps" -L dependency="$lib/release/deps" --target x86_64-unknown-linux-gnu)
for name in serde tikv_jemallocator node115_alt_trading_action_serialize; do
    libs=("$deps/lib$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
if [[ $case == stock ]]; then
    libs=("$deps/libserde_json"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "serde_json=${libs[0]}")
else
    args+=(--extern "serde_json=$base/libserde_json.rlib")
fi
(cd "$out"
"${args[@]}" -Csymbol-mangling-version=v0 -Clto=thin -Clinker=true -Csave-temps -Cllvm-args=-threads=2 -Ccodegen-units=8 \
    -Cllvm-args=-inline-threshold=320 -Cllvm-args=-inlinehint-threshold=320 test.rs)
done
