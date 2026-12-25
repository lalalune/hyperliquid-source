#!/bin/sh
set -eu
packet=$(dirname "$0")
out=${1:?supply a fresh output directory under work}
mkdir -p "$out"
for trial in 1 2; do
    rustc +1.95.0 --edition=2021 -Dwarnings "$packet/reference.rs" -o "$out/reference.$trial"
    python3 -B "$packet/verify.py" "$out/reference.$trial" > "$out/verify.$trial.log"
    cmp "$packet/verify.log" "$out/verify.$trial.log"
done
python3 -B "$packet/inventory.py" > "$out/inventory.log"
cmp "$packet/inventory.log" "$out/inventory.log"
cat "$out/verify.1.log" "$out/inventory.log"
