#!/bin/bash
# Run from repository root with a fresh work/<name> directory.
set -eu
packet=$(dirname "$0")
base=research/work-items/RE-001-i3925-lower-subaccount-address-ser/harness
vendor=src/node-runtime/vendor
d=$1
[[ "$d" =~ ^work/[A-Za-z0-9_-]+$ ]]
mkdir "$d"
cp -R "$base" "$d/probe"
head -36 "$base/src/main.rs" > "$d/probe/src/main.rs"
cat "$packet/emit.rs" >> "$d/probe/src/main.rs"
cp -R "$vendor/rmp-serde-1.3.0" "$d/rmp-serde"
sed -i 's|../../../../src/|../../../src/|g;s|../../../src/node-runtime/vendor/rmp-serde-1.3.0|../rmp-serde|' "$d/probe/Cargo.toml"
python3 - "$d" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])/'rmp-serde/src/encode.rs'
s = p.read_text()
key = '    fn serialize_newtype_struct<T: ?Sized + serde::Serialize>'
assert key in s
p.write_text(s.replace(key, '    #[inline(never)]\n'+key, 1))
PY
for variant in inline outline; do
    if [[ $variant == outline ]]; then
        cp -R "$vendor/rmp-0.8.15" "$d/rmp"
        sed -i 's|../../../src/node-runtime/vendor/rmp-0.8.15|../rmp|' "$d/probe/Cargo.toml"
        sed -i -E '/^pub fn write_(array_len|map_len|str)</i #[inline(never)]' "$d"/rmp/src/encode/{mod,str}.rs
    fi
    for i in 1 2; do
        CARGO_TARGET_DIR=$PWD/$d/$variant$i cargo +1.95.0 rustc -j3 --locked --offline --release --manifest-path "$d/probe/Cargo.toml" -- -C save-temps
    done
done
