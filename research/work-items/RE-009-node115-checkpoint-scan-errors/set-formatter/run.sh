#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
w=$1
rustc +1.95.0 -Vv
for i in a b; do
    mkdir -p "$w/$i"
    rustc +1.95.0 --edition=2024 --crate-name node115_startup_admission --crate-type rlib -O -Coverflow-checks=yes src/node115-startup-admission/src/lib.rs --out-dir "$w/$i"
    rustc +1.95.0 --edition=2024 -Adead_code -O -Coverflow-checks=yes -Ccodegen-units=1 -Clto=thin -Csave-temps --extern node115_startup_admission="$w/$i/libnode115_startup_admission.rlib" "$q/main.rs" --out-dir "$w/$i"
    "$w/$i/main"
done
python3 -B "$q/check.py" "$@"
