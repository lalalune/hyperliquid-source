#!/usr/bin/env bash
set -eu
here=$(dirname "$0")
out=${1:?fresh work directory}
[[ $out =~ ^work/[A-Za-z0-9_-]+$ ]]
mkdir "$out"
s=research/work-items/RE-002-node115-elf-json-struct-readers
d=$out/probe
mkdir "$d"
cp -r "$s"/{src,Cargo.lock,Cargo.toml} "$d/"
sed -i 's@../RE-002-node115-elf-json-small-map@../../../research/work-items/RE-002-node115-elf-json-small-map@' "$d/Cargo.toml"
p=$d/src/second.rs
sed -n '5,/^}/p' research/work-items/RE-002-node115-serde-user-abstraction/probe/src/main.rs >> "$p"
cat "$here/row.rs" >>"$p"
sed -i '/^crate::capture::readers! {/a\    at_40630d0::UserState;' "$p"
rustc +1.95.0 -Vv
RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0 cargo +1.95.0 rustc     -j3 --manifest-path "$d/Cargo.toml" --offline --locked --release --quiet     --target-dir "$out/second" --features second -- -Ccodegen-units=16 -Csave-temps -Clinker=true
mkdir "$out/second/objects"
ln "$out"/second/release/deps/json_struct_readers-*.json_struct_readers.*.rcgu.o "$out/second/objects/"
