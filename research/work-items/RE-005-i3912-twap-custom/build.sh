#!/bin/bash
set -eu
p=$(dirname "$0")
out=$1
test ! -e "$out"
base=research/work-items/RE-005-node115-error-drop-glue/candidate
cargo +1.95.0 build --locked --offline --manifest-path "$base/Cargo.toml" --jobs 5 \
    --release --target x86_64-unknown-linux-gnu --target-dir "$out/target"
cp "$base/src/tags.rs" "$p/model.rs" "$p/wrapper.rs" "$out/"
d=$out/target/x86_64-unknown-linux-gnu/release/deps
flags=(--target x86_64-unknown-linux-gnu --edition=2021 -Copt-level=3 -Ccodegen-units=16 -Cembed-bitcode=yes -Coverflow-checks=on -Ldependency="$d" -Ldependency="$out/target/release/deps")
for lib in anyhow bytes rmp_serde serde serde_json tikv_jemallocator; do
 files=("$d/lib$lib"-*.rlib)
 test "${#files[@]}" = 1
 flags+=(--extern "$lib=${files[0]}")
done
rustc +1.95.0 "${flags[@]}" --out-dir "$out" --crate-type rlib "$out/model.rs"
for mode in staticlib lib;do
 mkdir -p "$out/$mode"
 rustc +1.95.0 "${flags[@]}" --out-dir "$out/$mode" --crate-name node115_error_drop --extern model="$out/libmodel.rlib" --crate-type "$mode" -Clto=thin -Csave-temps "$out/wrapper.rs"
done
