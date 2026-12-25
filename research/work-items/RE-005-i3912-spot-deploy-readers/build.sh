#!/bin/bash
# build.sh OUT: offline ThinLTO build of main.rs against the patched model. OUT/spot5 holds the optimized objects.
set -euo pipefail
out=${1:?fresh directory under work}
p=$PWD/$(dirname "$0"); mkdir "$out"; out=$(cd "$out" && pwd)
bash research/work-items/RE-005-i3912-json-vote-register/deps.sh "$out/base"
b=$out/base/deps; d=$b/x86_64-unknown-linux-gnu/release/deps
cp -r src/node115-alt-trading-action-deserialize/src "$out/src"
patch -s -d "$out/src" -p1 < "$p/model.patch"
c=node115_alt_trading_action_deserialize; o=$out/spot5; mkdir "$o" "$o/tmp"
cfg=(--edition=2021 --target x86_64-unknown-linux-gnu "-Ldependency=$d" "-Ldependency=$b/release/deps" -Copt-level=3 -Cembed-bitcode=yes
 -Coverflow-checks=on --out-dir "$o/tmp" -Awarnings)
for lib in serde serde_json rmp_serde tikv_jemallocator const_hex alt_u256 bytes chrono; do f=("$d/lib$lib-"*.rlib); cfg+=(--extern "$lib=${f[0]}"); done
rustc +1.95.0 "${cfg[@]}" -Ccodegen-units=16 --crate-name $c --crate-type rlib "$out/src/lib.rs"
# the objects are complete before the link, which is not needed
rustc +1.95.0 "${cfg[@]}" -Ccodegen-units=5 --crate-name alt_action_harness --extern "$c=$o/tmp/lib$c.rlib" -Clto=thin -Csave-temps -Clinker=true "$p/main.rs"
mv "$o"/tmp/alt_action_harness.*.rcgu.o "$o/"; rm -r "$o/tmp"
rm -rf "$out/base"
