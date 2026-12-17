set -euo pipefail
d=$(dirname "$0")
s=src/node115-oracle-nested-keys
out=$1
mkdir -p "$out"
rustc --edition=2024 --crate-type=rlib --crate-name node115_oracle_nested_keys "$s/src/lib.rs" -O -Cembed-bitcode=yes -Coverflow-checks=yes -o "$out/libkeys.rlib"
rustc --edition=2024 "$d/probe.rs" --extern node115_oracle_nested_keys="$out/libkeys.rlib" -O -Csave-temps -Clto=thin -Coverflow-checks=yes -o "$out/probe"
rustc -V
python3 -V
objdump -V | head -1
sha256sum "$s"/src/{lib,native_filter}.rs "$d/probe.rs" tools/re007_oracle_sum_115.py
python3 "$d/compare.py" "$out"
