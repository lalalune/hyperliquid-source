#!/bin/bash
set -eu
out=$1
test ! -e "$out"
target=x86_64-unknown-linux-gnu
h=research/work-items/RE-010-alt-action-deserializers/harness
RUSTFLAGS="-Cembed-bitcode=yes" cargo +1.95.0 build --jobs 5 --release --offline --locked \
    --target "$target" --target-dir "$out" --manifest-path "$h/Cargo.toml" -p alt-action-harness --bin alt-action-harness
d="$out/$target/release/deps"
flags=(--target "$target" --edition=2021 -Copt-level=3 -Ccodegen-units=5 -Cembed-bitcode=yes
       -Coverflow-checks=on -Ldependency="$d" -Ldependency="$out/release/deps")
for lib in tikv_jemallocator serde serde_json rmp_serde; do
    files=("$d/lib$lib"-*.rlib)
    test "${#files[@]}" = 1
    flags+=(--extern "$lib=${files[0]}")
done
rustc +1.95.0 "${flags[@]}" --out-dir "$out" -Clto=thin --crate-type bin -Csave-temps "$(dirname "$0")/twap.rs"
mkdir "$out/strict"
sed '/^#\[derive(Deserialize)\]/a #[serde(deny_unknown_fields)]' "$(dirname "$0")/twap.rs" >"$out/strict/twap.rs"
rustc +1.95.0 "${flags[@]}" --out-dir "$out/strict" -Clto=thin --crate-type bin -Csave-temps "$out/strict/twap.rs"
