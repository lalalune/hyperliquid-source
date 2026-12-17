#!/bin/bash
set -euo pipefail
p=$(realpath "$(dirname "$0")")
root=$(realpath "$p/../../..")
items="$root/research/work-items"
out=$(mktemp -d)
echo "Separate build roots under $out"
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}
alloy=RE-002-node115-deps-wave-alloy-serde
jem=RE-002-i3929-sysroot-btree-fromiter-census/harness
src="$out/ctx/research/work-items"
mkdir -p "$src/$jem" "$out/empty"
ln -s "$root/src" "$out/ctx/src"
cp "$items/$jem/jem_abi.rs" "$src/$jem/"
cp -a "$items/$alloy" "$src/"
cat "$p/authorization.rs" >> "$src/$alloy/src/lib.rs"
sed -i 's/^fn main() {/fn main() {\n    std::hint::black_box(deps_alloy_serde::read_authorizations(std::hint::black_box("[]")));/' "$src/$alloy/src/main.rs"
for i in 1 2
do
    RUSTFLAGS="-C symbol-mangling-version=v0 --remap-path-prefix=$out/ctx=/src" \
        CARGO_HOME="$out/empty" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
        cargo +1.95.0 rustc --locked --release --offline --manifest-path "$src/$alloy/Cargo.toml" \
        --features json-str --bin alloy_codecs --target-dir "$out/build-$i" -- -Csave-temps -Clinker=true
    deps="$out/build-$i/release/deps"
    (cd "$deps" && sha256sum alloy_codecs-*.rcgu.o) > "$out/objects-$i.sha256"
    python3 -B "$p/rebuild.py" --objects "$deps"
done
cmp "$out/objects-1.sha256" "$out/objects-2.sha256"
wc -l "$out/objects-1.sha256"
sha256sum "$out/objects-1.sha256"

