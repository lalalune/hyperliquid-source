#!/bin/bash
# Static comparison only. The compiler outputs in these directories are never executed.
set -euo pipefail
out=${1:?Pass a fresh work/NAME directory}
[[ "$out" =~ ^work/[a-zA-Z0-9_-][a-zA-Z0-9._-]*$ && ! -e "$out" ]]
mkdir "$out"
items=research/work-items
packet=RE-005-node115-seqmap-cautious-readers
# The state harness leaves allocator imports unresolved at final link.
# Use its eight ThinLTO objects, as in the original census.
JOBS=3 bash "$items/$packet/build.sh" "$out" maps8
test "$(find "$out/maps8" -name '*.rcgu.o' | wc -l)" = 8
mv "$out/maps8" "$out/$packet"
python3 -B "$(dirname "$0")/build_rows.py" "$out"

packet=RE-001-node115-seqmap-debug
mkdir "$out/$packet"
rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=10 -Clto=thin \
    --crate-type=bin --crate-name=p -Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all \
    --out-dir "$out/$packet" "$items/$packet/probe.rs"

cargo +1.95.0 build --manifest-path "$items/RE-001-node115-foundation-occurrences/Cargo.toml" \
    --target-dir "$out/rate" --release --locked --offline -j3
CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build --manifest-path src/node115-base/Cargo.toml \
    --target-dir "$out/base" --release --locked --offline -j3
d=$out/base/release/deps
rate=$out/rate/release/deps
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie
    -L "dependency=$d" --extern "node115_base=$(echo "$d"/libnode115_base-*.rlib)")
packet=RE-001-node115-foundation-map-layouts
mkdir "$out/$packet"
rustc +1.95.0 --crate-name roots --crate-type=lib "${flags[@]}" -Ccodegen-units=1 \
    --emit=obj -o "$out/$packet/layouts.o" "$items/$packet/roots.rs"
packet=RE-001-node115-foundation-map-removal
mkdir "$out/$packet"
rustc +1.95.0 --crate-name erase "${flags[@]}" -Ccodegen-units=16 -Clto=thin -Csave-temps \
    --out-dir "$out/$packet" -L "dependency=$rate" \
    --extern "tikv_jemallocator=$(echo "$rate"/libtikv_jemallocator-*.rlib)" "$items/$packet/roots.rs"
