#!/bin/bash
# build.sh OUT: offline ThinLTO builds of the patched models. OUT/{actions8,actions16,multi4,wires3} hold the optimized objects.
set -euo pipefail
out=${1:?fresh directory under work}
root=$PWD; p=$root/$(dirname "$0"); mkdir "$out"; out=$(cd "$out" && pwd)
bash research/work-items/RE-005-i3912-json-vote-register/deps.sh "$out/base"
b=$out/base/deps; d=$b/x86_64-unknown-linux-gnu/release/deps
cp -r src/node115-alt-trading-action-deserialize/src "$out/src"
patch -s -d "$out/src" -p1 < "$p/actions.patch"
c=node115_alt_trading_action_deserialize
for n in 8 16; do
 o=$out/actions$n; mkdir "$o" "$o/tmp"
 cfg=(--edition=2021 --target x86_64-unknown-linux-gnu "-Ldependency=$d" "-Ldependency=$b/release/deps" -Copt-level=3 -Cembed-bitcode=yes
  -Coverflow-checks=on -Csymbol-mangling-version=v0 --out-dir "$o/tmp" "-Ccodegen-units=$n" -Awarnings)
 for lib in serde const_hex alt_u256 bytes chrono; do f=("$d/lib$lib-"*.rlib); cfg+=(--extern "$lib=${f[0]}"); done
 rustc +1.95.0 "${cfg[@]}" --crate-name $c --crate-type rlib "$out/src/lib.rs"
 for lib in serde_json rmp_serde tikv_jemallocator; do f=("$d/lib$lib-"*.rlib); cfg+=(--extern "$lib=${f[0]}"); done
 # the objects are complete before the link, which is not needed
 rustc +1.95.0 "${cfg[@]}" --crate-name alt_action_harness --extern "$c=$o/tmp/lib$c.rlib" -Clto=thin -Csave-temps -Clinker=true \
  research/work-items/RE-010-alt-action-deserializers/harness/src/main.rs
 mv "$o"/tmp/alt_action_harness.*.rcgu.o "$o/"; rm -r "$o/tmp"
done
# multi4: the RE-010 harness itself, through cargo, with the patched model and the DelayedAction readers of multi.rs
h=research/work-items/RE-010-alt-action-deserializers; m=node115-alt-trading-action-deserialize
mkdir -p "$out/tree/src" "$out/tree/research/work-items"
for x in src/*; do [ "$x" = src/$m ] || ln -s "$root/$x" "$out/tree/$x"; done
for x in research/work-items/RE-012-node115-tuple-line-writers; do ln -s "$root/$x" "$out/tree/$x"; done
cp -r src/$m "$out/tree/src/$m"; rm -r "$out/tree/src/$m/src"; cp -r "$out/src" "$out/tree/src/$m/src"
cp -r $h "$out/tree/$h"; cp "$p/multi.rs" "$out/tree/$h/harness/src/main.rs"
CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 CARGO_TARGET_DIR=$out/t RUSTFLAGS=-Csave-temps \
 cargo +1.95.0 build --locked --offline --release --target x86_64-unknown-linux-gnu -j "${JOBS:-4}" --manifest-path "$out/tree/$h/harness/Cargo.toml"
mkdir "$out/multi4"; mv "$out"/t/x86_64-unknown-linux-gnu/release/deps/alt_action_harness-*.alt_action_harness.*.rcgu.o "$out/multi4/"
rm -rf "$out/t" "$out/tree"
cp -r research/work-items/RE-008-fam-a-order-decoders/wires "$out/wires"
patch -s -d "$out/wires" -p1 < "$p/wires.patch"
sed -i "s|\.\./\.\./\.\./\.\./src/|$root/src/|" "$out/wires/Cargo.toml"
sed -i "s|\.\./\.\./\.\./\.\./\.\./research/|$root/research/|" "$out/wires/jem/Cargo.toml"
(cd "$out/wires" && CARGO_PROFILE_RELEASE_CODEGEN_UNITS=3 CARGO_TARGET_DIR=$out/t RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0" \
 cargo +1.95.0 build --locked --offline --release --target x86_64-unknown-linux-gnu -j "${JOBS:-4}")
mkdir "$out/wires3"; mv "$out"/t/x86_64-unknown-linux-gnu/release/deps/deps_content_bin-*.deps_content-*.rcgu.o.rcgu.o "$out/wires3/"
rm -rf "$out/t" "$out/base"
ls "$out"/{actions8,actions16,multi4,wires3}
