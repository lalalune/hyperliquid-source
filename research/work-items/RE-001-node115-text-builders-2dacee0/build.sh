#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-text-builders-2dacee0
base=research/work-items/RE-001-node115-foundation-smallmap-content-wave5/small_map/src
out=$1
mkdir -p "$out"
if [ "$#" = 1 ]; then
    export CARGO_TARGET_DIR="$(realpath "$out")/target"
    export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
    (cd research/work-items/RE-008-alt-vote-trackers/harness
     cargo +1.95.0 build --locked --offline --release --target x86_64-unknown-linux-gnu -j 4)
    deps="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
else
    deps=$2
fi
allocator=("$deps"/libtikv_jemallocator-*.rlib)
test "${#allocator[@]}" = 1
sed 's/^pub mod de;//' "$base/lib.rs" > "$out/lib.rs"
sed 's/pairs.windows(2).any(|w| w\[0\].0 == w\[1\].0)/pairs.array_windows::<2>().any(|[a, b]| a.0 == b.0)/' "$base/build.rs" > "$out/build.rs"
flags=(--edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes
       -Csymbol-mangling-version=v0 --crate-type=lib --out-dir "$out")
rustc +1.95.0 "${flags[@]}" --crate-name=small_map "$out/lib.rs"
rustc +1.95.0 "${flags[@]}" -L "dependency=$deps" --extern "tikv_jemallocator=${allocator[0]}" \
  --crate-name=map_rows --extern "small_map=$out/libsmall_map.rlib" --emit=obj \
  -Ccodegen-units=6 -Csave-temps "$p/src/rows.rs"
