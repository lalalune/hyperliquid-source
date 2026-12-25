#!/usr/bin/env bash
# RE-001 3906: build the 0x2c83740 probe into OUTDIR (rustc 1.95.0; -Zshare-generics needs RUSTC_BOOTSTRAP for crate up only).
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: build.sh OUTDIR}
mkdir -p "$out/first"
cp "$packet/main.rs" "$packet/up.rs" "$packet/je.c" "$out/first/"
cd "$out/first"
gcc -shared -fPIC -o libje.so je.c
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=off -Clto=thin)
RUSTC_BOOTSTRAP=1 rustc +1.95.0 "${flags[@]}" -Ccodegen-units=1 -Zshare-generics=yes --crate-type=rlib up.rs --out-dir=.
rustc +1.95.0 "${flags[@]}" -Ldependency=. -L. --extern up=libup.rlib -Ccodegen-units=4 -Csave-temps main.rs --out-dir=.
