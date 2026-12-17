#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
d=$(mktemp -d work/writer115.XXXXXXXX)
python3 "$p/../RE-005-node115-whole-serialization-proof/derive.py" "$d"
r=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes)
rustc +1.95.0 --version
"${r[@]}" --crate-type=rlib --crate-name=bincode_model -Cembed-bitcode=yes -Ccodegen-units=1 "$d/lib_vec.rs" -o "$d/libbincode_model.rlib"
"${r[@]}" --crate-type=bin --crate-name=body -Clto=thin -Ccodegen-units=4 -Csave-temps --extern bincode_model="$d/libbincode_model.rlib" --emit=obj --out-dir "$d" "$d/body.rs"
python3 "$p/verify.py" "$d"
