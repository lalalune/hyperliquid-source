#!/bin/bash
set -euo pipefail
h=$(dirname "$0")
w=$1
mkdir -p "$w"
bash "$h/../integrated-vectors/run.sh" "$w" >"$w/parent.log"
cmp "$w/parent.log" "$h/../integrated-vectors/offline.log"
rustc +1.95.0 -Vv
d=$w/deps/release/deps
rustc +1.95.0 --edition=2024 -Adead_code -O -Coverflow-checks=yes -L dependency="$d" \
    --extern node115_startup_admission="$(ls "$d"/libnode115_startup_admission*.rlib)" \
    "$h/cases.rs" --out-dir "$w"
binary=$PWD/$w/cases
(cd "$(mktemp -d "$w/escaped.XXXXXXXX")" && "$binary")
python3 -B "$h/verify_dispatch.py" "$@"
