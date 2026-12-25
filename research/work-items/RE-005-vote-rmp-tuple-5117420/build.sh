#!/usr/bin/env bash
set -euo pipefail
out=${1:?fresh work directory}
base=research/work-items/RE-005-i3912-csigner-owned-variant
mkdir "$out"
sed '/black_box(S::serialize_struct_variant/i\        black_box(S::serialize_tuple_variant as fn(_, _, _, _, _) -> _);' "$base/driver.rs" >"$out/driver.rs"
# Instantiate tuple and struct methods for the same tagged map.
cp "$base/build.sh" "$out/probe.sh"
bash "$out/probe.sh" "$out/owned"
