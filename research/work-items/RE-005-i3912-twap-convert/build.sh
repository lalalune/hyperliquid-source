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

# Same fields in source order instead of layout order.
mkdir "$out/control"
sed 's/(m, a, b, r, t) = (wire.m, wire.a.0, wire.b, wire.r, wire.t)/(a, b, r, m, t) = (wire.a.0, wire.b, wire.r, wire.m, wire.t)/' "$p/twap.rs" >"$out/control/twap.rs"
rustc +1.95.0 "${flags[@]}" --out-dir "$out/control" --crate-type lib \
    --emit=obj --extern decimal="$out/libdecimal.rlib" "$out/control/twap.rs"

# Only the two bool defaults differ. The wrapper cannot settle their presence.
mkdir "$out/required"
sed 's/, default)]/)]/' "$p/twap.rs" >"$out/required/twap.rs"
rustc +1.95.0 "${flags[@]}" --out-dir "$out/required" --crate-type lib \
    --emit=obj --extern decimal="$out/libdecimal.rlib" "$out/required/twap.rs"

# A separate by-value converter for the JSON wrapper.
mkdir "$out/value" "$out/sink"
cp "$p/value.rs" "$out/value/twap.rs"
cp "$out/err.rs" "$out/value/"
sed -e 's/s: \&mut String/s: String/' -e '/let s = std::mem::take(s);/d' "$p/decimal.rs" >"$out/value/decimal.rs"
rustc +1.95.0 "${flags[@]}" --out-dir "$out/value" --crate-type rlib "$out/value/decimal.rs"
for mode in value sink; do
    extra=()
    if test "$mode" = value; then extra+=(-Cllvm-args=-simplifycfg-sink-common=false); fi
    rustc +1.95.0 "${flags[@]}" "${extra[@]}" --out-dir "$out/$mode" --crate-type lib \
        --emit=obj --extern decimal="$out/value/libdecimal.rlib" "$out/value/twap.rs"
done
