#!/usr/bin/env bash
set -eu
here=$(dirname "$0")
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
  e+=(--extern "$name=${rlib[0]}")
done
rustc +1.95.0 --crate-name serde_json --cfg 'fast_arithmetic="64"' --edition=2021 --crate-type rlib -O --target x86_64-unknown-linux-gnu -Ccodegen-units=4 -Cembed-bitcode=yes -Coverflow-checks=yes -L dependency="$deps" "${e[@]}" --cfg 'feature="std"' --cfg 'feature="default"' --cfg 'feature="raw_value"' --cfg 'feature="unbounded_depth"' --out-dir "$out" "$out/src/lib.rs"
src=src/node115-alt-trading-action-serialize/src/vote_global.rs
for mode in word scalar nonzero unvalidated;do
    dir=$out/$mode
    mkdir "$dir"
    sed -n '263,347p' "$src" >"$dir/enum.rs"
    sed -i 's/Option<u32>/Option<std::num::NonZeroU64>/g; s/B(Option<u64>)/B(Option<DecimalString>)/' "$dir/enum.rs"
    case $mode in
        word) ty=Index;;
        scalar) ty=u64;;
        nonzero) ty=std::num::NonZeroU64;;
        unvalidated) ty='node115_alt_trading_action_serialize::unvalidated::Unvalidated<u64>';;
    esac
    sed -i -E "s/(Pm[avu]|Mbs)\(u64\)/\1($ty)/" "$dir/enum.rs"
    sed "/INCLUDE/r $dir/enum.rs" "$here/main.rs" >"$dir/test.rs"
    args=(rustc +1.95.0 -Awarnings -O -Coverflow-checks=yes --edition=2021
          -L dependency="$deps" -L dependency="$lib/release/deps" --target x86_64-unknown-linux-gnu)
    for name in serde tikv_jemallocator node115_alt_trading_action_serialize; do
        libs=("$deps/lib$name"-*.rlib)
        test "${#libs[@]}" = 1
        args+=(--extern "$name=${libs[0]}")
    done
    args+=(--extern "serde_json=$out/libserde_json.rlib")
    (cd "$dir"
    "${args[@]}" -Csymbol-mangling-version=v0 -Clto=thin -Clinker=true -Csave-temps -Cllvm-args=-threads=3 -Ccodegen-units=4 \
        -Cllvm-args=-inline-threshold=320 -Cllvm-args=-inlinehint-threshold=320 test.rs)
done
