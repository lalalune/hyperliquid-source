#!/usr/bin/env bash
# RE-005 #3912. Use the locked libraries prepared by the enum writer packet.
set -euo pipefail
libs=${1:?supply the work/aw.* directory from RE-005-node115-m-action-wire-a}
build=${2:?supply a new directory under work/}
arm=research/work-items/RE-005-node115-m-action-wire-a
pretty=research/work-items/RE-005-i3912-pretty-trailing-stop
target=x86_64-unknown-linux-gnu
dep=$libs/deps/$target/release/deps
host=$libs/deps/release/deps
mkdir "$build"
cp "$arm/driver.rs" "$build/option.rs"
# Hold the enum and its wire test constant. Change only the activation adapter.
python3 - "$arm/driver.rs" "$pretty/driver.rs" "$build/price.rs" <<'PY'
from pathlib import Path
import sys

base, previous, dest = map(Path, sys.argv[1:])
s, p = base.read_text(), previous.read_text()
assert s.count('"activationPx", &self.activation_px') == s.count('#[test]') == 1
s = s.replace('"activationPx", &self.activation_px', '"activationPx", &Price(&self.activation_px)')
dest.write_text(s.replace('#[test]', p[p.index("struct Price"):] + '\n#[test]'))
PY
jem=("$dep"/libtikv_jemallocator-*.rlib)
test "${#jem[@]}" = 1
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target"
       -L "dependency=$dep" -L "dependency=$host"
       --extern "serde_json=$libs/json/libserde_json.rlib"
       --extern "serde=$libs/serde/libserde.rlib" --extern "tikv_jemallocator=$jem")
rustc +1.95.0 --version --verbose
for mode in option price; do
    sha256sum "$build/$mode.rs"
    rustc +1.95.0 "${flags[@]}" --test "$build/$mode.rs" -o "$build/$mode-tests"
    "$build/$mode-tests"
    for i in 1 2; do
        dir="$build/$mode-$i"
        mkdir "$dir"
        cp "$build/$mode.rs" "$dir/driver.rs"
        rustc +1.95.0 "${flags[@]}" -Clto=thin -Csave-temps --crate-name tagged_arm_rmp \
            --out-dir "$dir" "$dir/driver.rs" -Ccodegen-units=2 -Cllvm-args=-inlinehint-threshold=225
    done
done
