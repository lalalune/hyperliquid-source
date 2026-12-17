#!/usr/bin/env bash
# Use an existing owned-gov offline dependency build. Adjust the MIT
# serializers in a private work copy of the source tree.
set -euo pipefail
d=$(dirname "$0")
out=${1:?fresh output directory}
target=x86_64-unknown-linux-gnu
base=${2:?owned-gov build directory}
driver=research/work-items/RE-005-i3912-owned-gov/driver.rs
mkdir "$out"
cp -r src/node115-alt-trading-action-serialize/src "$out/"
rustc +1.95.0 --version
sha256sum "$driver" "$d/encoding.rs" "$out/src/types.rs"
python3 - "$out/src/types.rs" "$d/encoding.rs" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
old = '''#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum AddressEncoding {
    Hex,
    Base58,
}
'''
s = p.read_text()
assert s.count(old) == 1
p.write_text(s.replace(old, Path(sys.argv[2]).read_text()))
PY
deps="$base/deps/$target/release/deps"
hostdeps="$base/deps/release/deps"
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target"
       -L "dependency=$deps" -L "dependency=$hostdeps")
externs() {
    args=()
    for name in "$@"; do
        libs=("$deps"/lib"$name"-*.rlib)
        test "${#libs[@]}" = 1
        args+=(--extern "$name=${libs[0]}")
    done
}
externs chrono const_hex serde serde_json
rustc +1.95.0 "${flags[@]}" -Cembed-bitcode=yes --crate-name node115_alt_trading_action_serialize \
    --crate-type lib "${args[@]}" --out-dir "$out" "$out/src/lib.rs"
externs serde rmp_serde rmp tikv_jemallocator
mkdir "$out/15"
rustc +1.95.0 "${flags[@]}" -Clto=thin -Csave-temps --crate-name tagged_arm_rmp \
    --extern "node115_alt_trading_action_serialize=$out/libnode115_alt_trading_action_serialize.rlib" \
    "${args[@]}" -Ccodegen-units=15 --out-dir "$out/15" "$driver"
nm -S --radix=d -C "$out/15/tagged_arm_rmp" | grep 'SendToEvmWithDataAction>::serialize'
mkdir "$out/control"
externs node115_alt_trading_action_serialize serde rmp_serde rmp tikv_jemallocator
rustc +1.95.0 "${flags[@]}" -Clto=thin -Csave-temps --crate-name tagged_arm_rmp \
    "${args[@]}" -Ccodegen-units=15 --out-dir "$out/control" "$driver"
# The node passes the name "Unvalidated" to a newtype serializer.
python3 - "$out/src" <<'PY'
from pathlib import Path
import sys
for filename, old, new in [
    ("payloads.rs", "pub data: EvmBytes,", "pub data: Unvalidated<EvmBytes>,"),
    ("bytes.rs", "impl Serialize for EvmBytes {", "impl Serialize for EvmBytes {\n    #[inline(always)]"),
]:
    p = Path(sys.argv[1]) / filename
    text = p.read_text()
    assert text.count(old) == 1
    p.write_text(text.replace(old, new))
PY
sha256sum "$out/src/"{bytes,payloads}.rs
externs chrono const_hex serde serde_json
mkdir "$out/17"
rustc +1.95.0 "${flags[@]}" -Cembed-bitcode=yes --crate-name node115_alt_trading_action_serialize \
    --crate-type lib "${args[@]}" --out-dir "$out/17" "$out/src/lib.rs"
externs serde rmp_serde rmp tikv_jemallocator
rustc +1.95.0 "${flags[@]}" -Clto=thin -Csave-temps --crate-name tagged_arm_rmp \
    --extern "node115_alt_trading_action_serialize=$out/17/libnode115_alt_trading_action_serialize.rlib" \
    "${args[@]}" -Ccodegen-units=17 --out-dir "$out/17" "$driver"
nm -S --radix=d -C "$out/17/tagged_arm_rmp" | grep 'SendToEvmWithDataAction>::serialize'
