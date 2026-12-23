#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
src=${2:-$here/src/lib.rs}
C="+1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=true -Aunexpected_cfgs"
export CARGO_INCREMENTAL=0
rustc $C --crate-type=rlib --crate-name lib -Ccodegen-units=4 --out-dir "$out" "$src" >&2
cd "$out"
rustc $C --crate-type=bin --crate-name main -Clto=thin -Csave-temps -L "$out" --extern lib="$out/liblib.rlib" -Clink-arg=-Wl,--unresolved-symbols=ignore-all --out-dir "$out" "$here/src/main.rs" >&2
echo "$out"
