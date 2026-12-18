#!/usr/bin/env bash
set -eu
here=$(dirname "$0")
base=$1
out=$2
mode=$3
mkdir "$out"
cp "$here/main.rs" "$out"
sed '/^\/\/\/ 256-bit/,$d' src/node115-alt-trading-action-deserialize/src/bytes.rs >"$out/bytes.rs"
units=5
case "$mode" in
    nested|standard) ;;
    single) sed -i 's/jail_until: Time/jail_until: InnerTime/' "$out/main.rs";;
    four) units=4;;
    six) units=6;;
    *) exit 2;;
esac
d=$base/x86_64-unknown-linux-gnu/release/deps
flags=(--edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes
       -L dependency="$d" -L dependency="$base/release/deps" -Csave-temps -Cllvm-args=-threads=4 -Clto=thin)
if [ "$mode" = nested ]; then
    s=$out/serde
    mkdir "$s"
    cp -r src/node-runtime/vendor/serde-1.0.229/src "$s"
    cp src/node-runtime/vendor/serde-1.0.229/{README.md,Cargo.toml} "$s"
    sed -i '1622s/fn end/#[inline(never)] fn end/' "$s/src/private/de.rs"
    sc=("$d"/libserde_core-*.rlib)
    sd=("$base"/release/deps/libserde_derive-*.so)
    o=("$base"/x86_64-unknown-linux-gnu/release/build/serde-*/out)
    OUT_DIR=$PWD/$o rustc +1.95.0 --crate-name serde --edition=2021 --target x86_64-unknown-linux-gnu --crate-type rlib -Copt-level=3 -Coverflow-checks=yes -Cembed-bitcode=yes --extern serde_core="$sc" --extern serde_derive="$sd" --cfg 'feature="derive"' --cfg 'feature="default"' --cfg 'feature="std"' --cfg 'feature="serde_derive"' --out-dir "$s" "$s/src/lib.rs"
    flags+=(--extern serde="$s/libserde.rlib")
    extra=
else
    extra=serde
fi
for lib in $extra chrono tikv_jemallocator rmp_serde; do
    libs=("$d"/lib"$lib"-*.rlib)
    test "${#libs[@]}" = 1
    flags+=(--extern "$lib=${libs[0]}")
done
rustc +1.95.0 "${flags[@]}" -Ccodegen-units="$units" --crate-name vote -A dead_code --out-dir "$out" "$out/main.rs"
