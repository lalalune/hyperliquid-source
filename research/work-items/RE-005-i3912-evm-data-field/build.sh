#!/usr/bin/env bash
set -eu
lib=$1
out=$2
deps=$lib/x86_64-unknown-linux-gnu/release/deps
mkdir "$out"
cp -r src/node-runtime/vendor/serde_json-1.0.154/src "$out"/
cp src/node-runtime/vendor/serde_json-1.0.154/{README.md,Cargo.toml} "$out"/
sed -i '/^fn format_escaped_str_contents</i#[inline(never)]' "$out/src/ser.rs"
sed -i "619s/inline/inline(never)/;691s/inline/inline(never)/;645s/inline/inline(always)/" "$out/src/ser.rs"
sed -i "314s/cold/cold]#[inline(never)/" "$out/src/error.rs"
e=()
for name in itoa memchr serde_core zmij;do
  rlib=("$deps/lib$name"-*.rlib)
  test "${#rlib[@]}" = 1
  e+=(--extern "$name=${rlib[0]}")
done
rustc +1.95.0 --crate-name serde_json --cfg 'fast_arithmetic="64"' --edition=2021 --crate-type rlib -O --target x86_64-unknown-linux-gnu -Ccodegen-units=4 -Cembed-bitcode=yes -Coverflow-checks=yes -L dependency="$deps" "${e[@]}" --cfg 'feature="std"' --cfg 'feature="default"' --cfg 'feature="raw_value"' --cfg 'feature="unbounded_depth"' --out-dir "$out" "$out/src/lib.rs"
base=$out
here=$(dirname "$0")
for case in borrowed owned; do
out=$base/$case
mkdir "$out"
cp "$here/probe.rs" "$out/test.rs"
if [[ $case == owned ]]; then
    sed -i "s/Message<'a>/Message/;s/data: &'a Data/data: Data/" "$out/test.rs"
fi
args=(rustc +1.95.0 -Awarnings -O -Coverflow-checks=yes --edition=2021
      -L dependency="$deps" -L dependency="$lib/release/deps" --target x86_64-unknown-linux-gnu)
for name in serde tikv_jemallocator const_hex; do
    libs=("$deps/lib$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
args+=(--extern "serde_json=$base/libserde_json.rlib")
(cd "$out"
"${args[@]}" -Csymbol-mangling-version=v0 -Clto=thin -Clinker=true -Csave-temps -Cllvm-args=-threads=2 -Ccodegen-units=1 \
    -Cllvm-args=-inline-threshold=250 -Cllvm-args=-inlinehint-threshold=250 test.rs)
done
