#!/bin/bash
set -eu
p=$(dirname "$0")
out=$1
test ! -e "$out"
mkdir -p "$out"
target=x86_64-unknown-linux-gnu
h=research/work-items/RE-010-alt-action-deserializers/harness
CARGO_PROFILE_RELEASE_LTO=off cargo +1.95.0 build --jobs 5 --release --offline --locked \
    --target "$target" --target-dir "$out" --manifest-path "$h/Cargo.toml" -p alt-action-readers
d="$out/$target/release/deps"
flags=(--target "$target" --edition=2021 -Copt-level=3 -Ccodegen-units=16 -Clto=off
       -Coverflow-checks=on -Ldependency="$d" -Ldependency="$out/release/deps")
for lib in serde serde_json rmp_serde node115_alt_trading_action_deserialize; do
    files=("$d/lib$lib"-*.rlib)
    test "${#files[@]}" = 1
    flags+=(--extern "$lib=${files[0]}")
done
cp "$p/decimal.rs" "$out/"
# Layout probe for the 16-bit tag, 112-byte result and success niche 418.
python3 - "$out/err.rs" <<'PY'
from pathlib import Path
import sys
variants = ['Large([u64;13])', 'Text(String)', 'Bytes([u8;20])', 'Wide(u128)']
variants.extend(f'Other{i}' for i in range(4, 418))
Path(sys.argv[1]).write_text('pub enum Error {' + ','.join(variants) + '}\n')
PY
rustc +1.95.0 "${flags[@]}" --out-dir "$out" --crate-type rlib "$out/decimal.rs"
rustc +1.95.0 "${flags[@]}" --out-dir "$out" --crate-type lib --emit=obj --extern decimal="$out/libdecimal.rlib" "$p/twap.rs"

# Extent-matched negative control. Change only the TWAP object's LTO setting.
mkdir "$out/thin"
rustc +1.95.0 "${flags[@]/-Clto=off/-Clto=thin}" --out-dir "$out/thin" --crate-type lib \
    --emit=obj --extern decimal="$out/libdecimal.rlib" "$p/twap.rs"
