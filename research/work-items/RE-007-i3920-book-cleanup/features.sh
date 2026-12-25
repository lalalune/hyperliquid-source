#!/usr/bin/env bash
# Preserve the earlier eight-CGU probe, vary only two hashbrown features.
set -euo pipefail
p=research/work-items/RE-007-node115-i3920-pair-a
d=${1:?fresh scratch}
[[ "$d" == work/* && "$d" != *..* && ! -e "$d" ]]
mkdir -p "$d"
export TMPDIR="$PWD/$d"
v="$PWD/src/node115-risk-spot-hold-reserve/vendor"
rust=(rustc +1.95.0 --target x86_64-unknown-linux-gnu -O -Coverflow-checks=yes --remap-path-prefix="$PWD"=.)
lib=("${rust[@]}" --crate-type=rlib --cap-lints=allow)
for feature in original allocator inline both; do
  out="$d/$feature"
  mkdir "$out"
  "${lib[@]}" --out-dir "$out" --crate-name equivalent "$v/equivalent-1.0.3/src/lib.rs"
  extra=()
  if [[ $feature == allocator || $feature == both ]]; then
    "${lib[@]}" --out-dir "$out" --edition=2021 --crate-name allocator_api2 \
      research/work-items/RE-001-node115-fam-a-type-drop-glue/harness/a/src/lib.rs
    extra+=(--cfg 'feature="allocator-api2"' --extern allocator_api2="$out/liballocator_api2.rlib")
  fi
  if [[ $feature == inline || $feature == both ]]; then
    extra+=(--cfg 'feature="inline-more"')
  fi
  "${lib[@]}" --out-dir "$out" --edition=2021 --crate-name hashbrown "${extra[@]}" \
    "$v/hashbrown-0.15.2/src/lib.rs"
  "${lib[@]}" --out-dir "$out" --edition=2021 --crate-name indexmap --cfg 'feature="std"' \
    -Ldependency="$out" --extern hashbrown="$out/libhashbrown.rlib" --extern equivalent="$out/libequivalent.rlib" \
    "$v/indexmap-2.7.1/src/lib.rs"
  "${rust[@]}" --out-dir "$out" --edition=2024 --crate-name probe --crate-type=bin \
    -Csave-temps -Clinker=true -Clto=thin -Ccodegen-units=8 -Ldependency="$out" \
    --extern indexmap="$out/libindexmap.rlib" "$p/book.rs"
done
