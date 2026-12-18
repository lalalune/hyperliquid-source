#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)
items="$PWD/research/work-items"
alloy=RE-002-node115-deps-wave-alloy-serde
jem=RE-002-i3929-sysroot-btree-fromiter-census/harness
src="$out/ctx/research/work-items"
mkdir -p "$src/$jem" "$out/empty" "$out/objects"
test -L "$out/ctx/src" || ln -s "$PWD/src" "$out/ctx/src"
cp "$items/$jem/jem_abi.rs" "$src/$jem/"
cp -a "$items/$alloy" "$src/"
# serde_json 1.0.152 has the same locked dependency list and the target's panic lines.
sed -i -e 's|node115-db/vendor/serde_json-1.0.157|global-constants/vendor/serde_json-1.0.152|' \
    -e 's/=1.0.157/=1.0.152/' "$src/$alloy/Cargo.toml"
sed -i '/^name = "serde_json"/{n;s/1.0.157/1.0.152/;}' "$src/$alloy/Cargo.lock"
echo "5a1436e6911c9b3d063630d32715d6af7550c00cc910873e5cf9c0cff2a8b2f8  $src/$alloy/Cargo.lock" | sha256sum -c -
if [[ ${2:-} == key ]]; then
    # A second owner of io::Error keeps its destructor callable during optimization.
    sed -e '/^mod rpc {/r '"$here/key.rs" -e 's/index: U256/index: JsonStorageKey/' \
        -e '/pub fn read(raw:/a\                drop(std::hint::black_box(Ok::<_,std::io::Error>(raw)));' \
        -e '/^    readers! {/r '"$here/additional.rs" "$here/readers.rs" >> "$src/$alloy/src/lib.rs"
elif [[ ${2:-} == wrappers ]]; then
    sed -e '/^mod rpc {/r '"$here/slot.rs" -e 's/index: U256/index: JsonStorageKey/' \
        -e '/^    readers! {/r '"$here/additional.rs" "$here/readers.rs" >> "$src/$alloy/src/lib.rs"
else
    cat "$here/readers.rs" >> "$src/$alloy/src/lib.rs"
fi
sed -i '/^fn main() {/a\    deps_alloy_serde::read(std::hint::black_box("{}"));' "$src/$alloy/src/main.rs"
RUSTFLAGS="-C symbol-mangling-version=v0 --remap-path-prefix=$out/ctx=/src" \
        CARGO_HOME="$out/empty" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
        cargo +1.95.0 rustc -j2 --locked --release --offline --manifest-path "$src/$alloy/Cargo.toml" \
        --features json-str --bin alloy_codecs --target-dir "$out/target" -- -Csave-temps -Clinker=true
for o in "$out"/target/release/deps/alloy_codecs-*.rcgu.o; do
 if [[ $o != *no-opt* ]]; then cp "$o" "$out/objects"; fi
done
