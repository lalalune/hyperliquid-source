#!/usr/bin/env bash
# Replay the lookup cases in a separate rlib so caller and collection retain their own bindings.
set -eu
lookup=research/work-items/RE-001-node115-foundation-map-lookup
deps=$1
out=$2
mkdir -p "$out"
flags=(--edition=2024 -C opt-level=3 -C overflow-checks=yes -C codegen-units=16
       -C save-temps --out-dir "$out" -L "dependency=$deps")
# Keep all 724 method pointers, changing only the entry point and the relative include.
sed -e 's/^        fn main()/        pub fn retain_all()/' \
    -e "s|../RE-001-node115-foundation-map-call-bindings/|$PWD/research/work-items/RE-001-node115-foundation-map-call-bindings/|" \
    "$lookup/roots.rs" > "$out/lib.rs"
cat "$(dirname "$0")/extra.rs" >> "$out/lib.rs"
echo 'fn main() { look::retain_all(); look::extra() }' > "$out/main.rs"
rustc +1.95.0 --crate-name look --crate-type rlib "${flags[@]}" -C embed-bitcode=yes \
    -C relocation-model=pic --extern "node115_base=$(echo "$deps"/libnode115_base-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib)" "$out/lib.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin \
    --extern "look=$out/liblook.rlib" "$out/main.rs"
