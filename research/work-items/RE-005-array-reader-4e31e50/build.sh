#!/usr/bin/env bash
set -eu
src=research/work-items/RE-005-ext-length-4e333d0
tmp=$(mktemp -d work/array.XXXXXX)
cp "$src/build.sh" "$tmp/array.sh"
cat >"$tmp/byte.rs" <<'RS'
#[inline(never)]
pub fn byte(buf: &[u8]) -> Result<u8, rmp_serde::decode::Error> {
    serde::Deserialize::deserialize(&mut rmp_serde::Deserializer::from_read_ref(buf))
}
RS
sed -i '/^bash "$variant\/build.sh"/i cp "$(dirname "$0")/byte.rs" "$variant/byte.rs"\nsed -i \x27/^fn main()/a\\    black_box(alt_action_harness::byte as fn(_) -> _);\x27 "$variant/probe.rs"\nsed -i \x27/^export CARGO_TARGET_DIR/i cp "$here/byte.rs" "$t/src/lib.rs"\x27 "$variant/build.sh"' "$tmp/array.sh"
bash "$tmp/array.sh" "$1"
