#!/usr/bin/env bash
# Compile the probe (never run). Run at the repository root: build.sh OUT (a new directory, may be outside the tree).
# It is the RE-001-map-void-3c98000 build (RE-002-node115-elf-json-small-map model, 8 codegen units) with models.rs
# of this packet, which adds two never-inlined B-tree consumers, with the allocator entry points renamed to the
# prefixed jemalloc names the node imports (symbol names only), and without that packet test step.
set -euo pipefail
if [ "$#" -ne 1 ]; then echo "usage: build.sh OUT" >&2; exit 2; fi
out=$(realpath -m "$1")
root=$PWD
mkdir "$out"
base=research/work-items/RE-002-node115-elf-json-small-map
void=research/work-items/RE-001-map-void-3c98000
mkdir -p "$out/src/node-runtime" "$out/research/work-items"
ln -s "$root/src/node-runtime/vendor" "$out/src/node-runtime/vendor"
cp -R "$base" "$out/research/work-items/"
m="$out/$base"
cp "$(dirname "$0")/models.rs" "$m/models.rs"
sed -i -e "s/\bsdallocx\b/_rjem_sdallocx/g" -e "s/\bmalloc\b/_rjem_malloc/g" "$m/src/main.rs"
cat "$void/value.rs" >> "$m/pairs/src/lib.rs"
sed -i 's/^            keep();/&\n            black_box(<Void as Deserialize>::deserialize::<\&mut Reader> as *const ());/' "$m/src/main.rs"
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=8 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 RUSTFLAGS="-Csymbol-mangling-version=v0"
cargo +1.95.0 rustc --manifest-path "$m/Cargo.toml" --offline --locked --release --target x86_64-unknown-linux-gnu --target-dir "$out/target" -- -Csave-temps -Clinker=true
mkdir "$out/objects"
for obj in "$out"/target/x86_64-unknown-linux-gnu/release/deps/json_small_map-*.rcgu.o; do
    [[ "$obj" == *no-opt* ]] || cp "$obj" "$out/objects/"
done
