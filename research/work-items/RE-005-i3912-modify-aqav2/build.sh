#!/usr/bin/env bash
set -eu
here=$(dirname "$0")
base=$1
out=$2
mode=$3
mkdir "$out"
cp "$here/main.rs" "$out"
src=src/node115-alt-trading-action-deserialize/src
cp "$src"/{outcome,unvalidated}.rs "$out/"
sed -n '1,71{2d;s/Deserializer, Error, MapAccess/Deserializer, MapAccess/;p;}' "$src/decode.rs" > "$out/decode.rs"
sed '/^\/\/\/ 256-bit/,$d' src/node115-alt-trading-action-deserialize/src/bytes.rs >"$out/bytes.rs"
units=5
case "$mode" in
    strict|permissive) ;;
    four) units=4;;
    *) exit 2;;
esac
python3 - "$out/main.rs" "$src/vote_global.rs" "$mode" <<'INNER'
from pathlib import Path
import sys
probe, src = map(Path, sys.argv[1:3])
text = src.read_text()
name = 'pub enum ValidatorL1VoteAction {'
start = text.rindex('#[derive(Deserialize)]', 0, text.index(name))
enum = text[start:text.index('\n}', text.index(name))+2]
rule = '#[serde(deny_unknown_fields)]\n'
assert enum.count(rule) == 1
if sys.argv[3] == 'permissive':
    enum = enum.replace(rule, '')
probe.write_text(probe.read_text().replace('// VOTE_ENUM', enum))
INNER
d=$base/x86_64-unknown-linux-gnu/release/deps
flags=(--edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes
       -L dependency="$d" -L dependency="$base/release/deps" -Csave-temps -Cllvm-args=-threads=4 -Clto=thin)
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
for lib in chrono tikv_jemallocator rmp_serde; do
    libs=("$d"/lib"$lib"-*.rlib)
    test "${#libs[@]}" = 1
    flags+=(--extern "$lib=${libs[0]}")
done
rustc +1.95.0 "${flags[@]}" -Ccodegen-units="$units" --crate-name vote -A dead_code --out-dir "$out" "$out/main.rs"
