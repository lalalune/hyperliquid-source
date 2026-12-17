#!/usr/bin/env bash
set -euo pipefail
out=${1:?fresh output directory}
base=${2:?owned-gov build directory}
liquid=${3:?owned-liquidate build directory}
d=$(dirname "$0")
target=x86_64-unknown-linux-gnu
deps="$base/deps/$target/release/deps"
mkdir "$out"
python3 - "$liquid/driver.rs" "$d/impl.rs" "$out" <<'PY'
from pathlib import Path
import sys, textwrap
base, impl, out = map(Path, sys.argv[1:])
s = base.read_text()
a = s.index("    pub struct CreateVaultAction")
b = s.index("    #[derive(Serialize)]\n    pub struct DecimalString", a)
fields = s[a:b].replace('        #[serde(skip_serializing_if = "Option::is_none")]\n', '')
driver = s[:s.rindex('    #[derive', 0, a)] + fields + textwrap.indent(impl.read_text(), "    ") + s[b:]
(out / "positive.rs").write_text(driver)
old = "if Option::is_none(&self.max_usdc_fee) { 0 } else { 1 }"
assert driver.count(old) == 1
(out / "control.rs").write_text(driver.replace(old, "usize::from(self.max_usdc_fee.is_some())"))
PY
rustc +1.95.0 --version
sha256sum "$out/positive.rs" "$out/control.rs"
args=()
for name in node115_alt_trading_action_serialize serde rmp_serde rmp tikv_jemallocator; do
    libs=("$deps"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
for mode in positive control; do
    mkdir "$out/$mode"
    rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps \
        --target "$target" --crate-name tagged_arm_rmp "${args[@]}" -L "dependency=$deps" \
        -L "dependency=$base/deps/release/deps" --out-dir "$out/$mode" "$out/$mode.rs" \
        -Ccodegen-units=4
    nm -S --radix=d -C "$out/$mode/tagged_arm_rmp" | grep '::CreateVaultAction as .*>::serialize'
done
