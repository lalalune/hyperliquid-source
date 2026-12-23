#!/usr/bin/env bash
set -euo pipefail
# Stage the two existing models in isolated directories so their crate graphs stay intact.
base=$1
out=$2
mkdir "$out"
src=research/work-items
mkdir "$out/pair" "$out/side"
cp "$src/RE-005-i3912-named-outcomes/main.rs" "$out/pair/"
sed -i 's/Serializer<Vec<u8>>/Serializer<\&mut rmp_serde::encode::FallibleWriter>/' "$out/pair/main.rs"
sed '/^enc=/a sed -i "s/^struct FallibleWriter/pub struct FallibleWriter/" "$enc"' \
    "$src/RE-005-i3912-named-outcomes/build.sh" >"$out/pair/build.sh"
bash "$out/pair/build.sh" "$base" "$out/named" pairs
cp "$src/RE-005-outcome-fallible-50c0580/main.rs" "$out/side/"
sed 's/^for mode in first repeat marker vec tree children; do$/for mode in first children; do/' \
    "$src/RE-005-outcome-fallible-50c0580/build.sh" >"$out/side/build.sh"
bash "$out/side/build.sh" "$base" "$out/group"
