#!/usr/bin/env bash
set -euo pipefail
out=${1:?fresh output directory}
base=${2:?owned-gov build directory}
target=x86_64-unknown-linux-gnu
deps="$base/deps/$target/release/deps"
mkdir "$out"
# Reuse the small tagged enum with the owned Vec writer.
python3 - "$out/driver.rs" <<'PY'
from pathlib import Path
import sys
packets = Path("research/work-items")
tagged = (packets / "RE-005-i3912-tagged-order-arms/driver.rs").read_text()
gov = (packets / "RE-005-i3912-owned-gov/driver.rs").read_text()
s = tagged[:tagged.index('#[inline(never)]')]
s = s.replace('    CreateVault(arms::', '''    NetChildVaultPositions(wire::payloads::NetChildVaultPositionsAction),
    CreateVault(arms::''')
s += gov[gov.index('fn owned'):gov.index('#[derive(Serialize)]')]
Path(sys.argv[1]).write_text(s + '''
fn main() {
    black_box(owned::<Action> as fn(&Action) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
''')
PY
rustc +1.95.0 --version
sha256sum "$out/driver.rs"
args=()
for name in node115_alt_trading_action_serialize serde rmp_serde rmp tikv_jemallocator; do
    libs=("$deps"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
for mode in 4 6; do
    mkdir "$out/$mode"
    rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps \
        --target "$target" --crate-name tagged_arm_rmp "${args[@]}" -L "dependency=$deps" \
        -L "dependency=$base/deps/release/deps" --out-dir "$out/$mode" "$out/driver.rs" \
        -Ccodegen-units="$mode"
    nm -S --radix=d -C "$out/$mode/tagged_arm_rmp" | grep '::LiquidateAction>::serialize'
done
