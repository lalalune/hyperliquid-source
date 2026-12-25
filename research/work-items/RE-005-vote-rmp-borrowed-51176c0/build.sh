#!/usr/bin/env bash
set -euo pipefail
out=${1:?fresh work/subdirectory}
[[ "$out" =~ ^work/[a-zA-Z0-9_-]+$ ]]
base=research/work-items/RE-005-i3912-csigner-owned-variant
mod=$out/mod
mkdir "$out" "$mod"
cp -r research/work-items/RE-010-i3912-action-serializers-rmp0814/harness "$mod/"
cp -r src/node115-db/vendor/rmp-0.8.14 "$mod/rmp"
cp -r src/node-runtime/vendor/rmp-serde-1.3.0 "$mod/rmps"
sed -i 's|../../RE-012-|../../../../research/work-items/RE-012-|
s|../../../../src/node115-db/vendor/rmp-0.8.14|../rmp|
s|../../../../src/node-runtime/vendor/rmp-serde-1.3.0|../rmps|' "$mod/harness/Cargo.toml"
sed '/black_box(S::serialize_struct_variant/i\        black_box(S::serialize_tuple_variant as fn(_, _, _, _, _) -> _);
 /let mut s = rmp_serde::Serializer/,/Ok(s.into_inner())/c\    rmp_serde::to_vec_named(a)' "$base/driver.rs" >"$out/driver.rs"
sed -e "s|^manifest=.*|manifest=$mod/harness/Cargo.toml|" \
    -e 's/for i in 2 8/for i in 10/' "$base/build.sh" >"$out/probe.sh"
export CARGO_TARGET_DIR="$PWD/$out/deps"
sed -i '/^pub fn write_map_len</i#[inline]' "$mod/rmp/src/encode/mod.rs"
bash "$out/probe.sh" "$out/control"
# The only use of the successful Marker is to discard it. Drop it in
# the closure and propagate ValueWriteError without changing its type.
sed -i '18s/{encode, Marker}/encode/
182s/inline/inline(always)/
184s/Result<Marker/Result<()/
735s/inline/inline(always)/
701s/len))/len).map(drop))/
737s/len))/len).map(drop))/' "$mod/rmps/src/encode.rs"
bash "$out/probe.sh" "$out/borrowed"
