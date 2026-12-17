#!/usr/bin/env bash
set -euo pipefail
d=$(dirname "$0")
out=${1:?fresh output directory}
base=${2:?owned-gov build directory}
send=${3:?owned-send build directory}
driver=research/work-items/RE-005-i3912-owned-gov/driver.rs
target=x86_64-unknown-linux-gnu
deps="$base/deps/$target/release/deps"
mkdir "$out"
cp -r "$send/src" "$out/"
python3 - "$out/src" "$d/values.rs" <<'PY'
from pathlib import Path
import sys
root = Path(sys.argv[1])
p = root / 'types.rs'
p.write_text(p.read_text() + Path(sys.argv[2]).read_text())
p = root / 'payloads.rs'
old = 'pub assets: UnvalidatedCollection<BTreeSet<Asset>>'
assert p.read_text().count(old) == 1
p.write_text(p.read_text().replace(old, 'pub assets: UnvalidatedCollection<OrderedValues<Asset>>'))
PY
rustc +1.95.0 --version
sha256sum "$driver" "$out/src/"{types,payloads,bytes}.rs
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target"
       -L "dependency=$deps" -L "dependency=$base/deps/release/deps")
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
for n in 18 15; do
    mkdir "$out/$n"
    rustc +1.95.0 "${flags[@]}" -Clto=thin -Csave-temps --crate-name tagged_arm_rmp \
        --extern "node115_alt_trading_action_serialize=$out/libnode115_alt_trading_action_serialize.rlib" \
        "${args[@]}" -Ccodegen-units="$n" --out-dir "$out/$n" "$driver"
    nm -S --radix=d -C "$out/$n/tagged_arm_rmp" | grep 'NetChildVaultPositionsAction>::serialize'
done
