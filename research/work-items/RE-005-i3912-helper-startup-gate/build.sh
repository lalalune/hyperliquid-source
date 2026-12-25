#!/usr/bin/env bash
set -euo pipefail
packet=research/work-items/RE-005-i3912-helper-startup-gate
out=$1
test ! -e "$out"
mkdir -p "$out"/{gate,initializer}
rustc +1.95.0 -vV
flags=(--edition=2021 --target=x86_64-unknown-linux-gnu --crate-name=chain_probe
       -Csymbol-mangling-version=v0 -Coverflow-checks=on "$packet/gate.rs")
rustc +1.95.0 "${flags[@]}" -Copt-level=3 -Clto=thin -Csave-temps -Ccodegen-units=1 --out-dir "$out/gate"
rustc +1.95.0 "${flags[@]}" -Copt-level=2 -Csave-temps -Ccodegen-units=16 --out-dir "$out/initializer"
"$out/gate/chain_probe" > "$out/results.bin"
sha256sum "$out/results.bin"
