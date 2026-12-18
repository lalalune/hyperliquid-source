#!/bin/bash
set -eu
p=$(dirname "$0")
dir=$1
test ! -e "$dir"
h=research/work-items/RE-010-alt-action-serializers/harness
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=3 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --jobs 5 \
    --target-dir "$dir/deps" --target x86_64-unknown-linux-gnu --offline --locked --release \
    --manifest-path "$h/Cargo.toml"
out=$dir/value
mkdir "$out"
d=$dir/deps/x86_64-unknown-linux-gnu/release/deps
cfg=(--edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency=$dir/deps/release/deps -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on -Ccodegen-units=3 --out-dir "$out")
for lib in serde serde_json chrono const_hex;do
 f=("$d"/lib"$lib"-*.rlib)
 cfg+=(--extern "$lib=${f[0]}")
done
cp -r src/node115-alt-trading-action-serialize/src "$out/"
sed -i '0,/token: Unvalidated<Token>,/s//token: InputToken,/' "$out/src/vote_global.rs"
cat "$p/token.rs" >> "$out/src/vote_global.rs"
crate=node115_alt_trading_action_serialize
rustc +1.95.0 "${cfg[@]}" --crate-name "$crate" --crate-type rlib "$out/src/lib.rs"
for lib in rmp_serde tikv_jemallocator; do
 f=("$d"/lib"$lib"-*.rlib)
 cfg+=(--extern "$lib=${f[0]}")
done
rustc +1.95.0 "${cfg[@]}" --crate-name alt_action_harness --extern "$crate=$out/lib$crate.rlib" -Clto=thin -Csave-temps --crate-type bin research/work-items/RE-010-alt-action-serializers/harness/src/main.rs
