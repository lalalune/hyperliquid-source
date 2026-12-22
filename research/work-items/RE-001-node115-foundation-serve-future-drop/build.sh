#!/usr/bin/env bash
# RE-001 3906: build the 0x2a98d90 probe into OUTDIR (rustc 1.95.0, std only).
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: build.sh OUTDIR}
mkdir -p "$out/first"
out=$(cd "$out" && pwd)
cp "$packet/main.rs" "$out/first/"
cd "$out/first"
rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=off -Clto=thin -Ccodegen-units=4 -Csave-temps main.rs --out-dir=.
