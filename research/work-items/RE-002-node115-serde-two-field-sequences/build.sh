#!/bin/bash
set -euo pipefail
p=$(realpath "$(dirname "$0")")
root=$(realpath "$p/../../..")
items="$root/research/work-items"
out=$(mktemp -d)
echo "Separate build roots under $out"
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}
prim="$items/RE-002-i3929-serde-prim-vendor-wave1/harness"
alloy=RE-002-node115-deps-wave-alloy-serde
jem=RE-002-i3929-sysroot-btree-fromiter-census/harness
cp -a "$prim" "$out/harness"
cp "$p/"{main,lib}.rs "$out/harness/crate_prim/src/"
sed -i 's/"preserve_order"/"preserve_order", "unbounded_depth"/' "$out/harness/crate_prim/Cargo.toml"
src="$out/ctx/research/work-items"
mkdir -p "$src/$jem" "$out/empty"
ln -s "$root/src" "$out/ctx/src"
cp "$items/$jem/jem_abi.rs" "$src/$jem/"
cp -a "$items/$alloy" "$src/"
cat "$p/transfer.rs" >> "$src/$alloy/src/lib.rs"
sed -i 's/^fn main() {/fn main() {\n    std::hint::black_box(deps_alloy_serde::transfer_queue(std::hint::black_box("[]")));/' "$src/$alloy/src/main.rs"
for i in 1 2
do
    RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
        cargo +1.95.0 rustc --locked --release --offline --target x86_64-unknown-linux-gnu \
        --manifest-path "$out/harness/Cargo.toml" -p hl_i3929_spw1_prim \
        --target-dir "$out/prim-$i" --bin hl_i3929_spw1_prim -- -Clinker=true
    RUSTFLAGS="-C symbol-mangling-version=v0 --remap-path-prefix=$out/ctx=/src" \
        CARGO_HOME="$out/empty" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
        cargo +1.95.0 rustc --locked --release --offline --manifest-path "$src/$alloy/Cargo.toml" \
        --features json-str --bin alloy_codecs --target-dir "$out/alloy-$i" -- -Csave-temps -Clinker=true
    python3 -B "$p/rebuild.py" --objects "$out/prim-$i/x86_64-unknown-linux-gnu/release/deps" \
        --alloy "$out/alloy-$i/release/deps"
done
